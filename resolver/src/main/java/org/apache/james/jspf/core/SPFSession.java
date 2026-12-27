/****************************************************************
 * Licensed to the Apache Software Foundation (ASF) under one   *
 * or more contributor license agreements.  See the NOTICE file *
 * distributed with this work for additional information        *
 * regarding copyright ownership.  The ASF licenses this file   *
 * to you under the Apache License, Version 2.0 (the            *
 * "License"); you may not use this file except in compliance   *
 * with the License.  You may obtain a copy of the License at   *
 *                                                              *
 *   http://www.apache.org/licenses/LICENSE-2.0                 *
 *                                                              *
 * Unless required by applicable law or agreed to in writing,   *
 * software distributed under the License is distributed on an  *
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY       *
 * KIND, either express or implied.  See the License for the    *
 * specific language governing permissions and limitations      *
 * under the License.                                           *
 ****************************************************************/


package org.apache.james.jspf.core;

import org.apache.james.jspf.core.exceptions.PermErrorException;
import org.apache.james.jspf.core.exceptions.TempErrorException;
import org.xbill.DNS.Name;
import org.xbill.DNS.TextParseException;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * 
 * This Class is used as a container between the other classes. All necessary
 * values get stored here and get retrieved from here.
 * 
 */

public class SPFSession implements MacroData {

    /**
     * @param s an identity of the SMTP session
     * @return the identity without its leading and trailing spaces and tabs: unlike String.trim, a
     *         control character stays, so that it makes a malformed domain instead of another one
     */
    private static String trimSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) {
            end--;
        }
        return s.substring(start, end);
    }

    /**
     * @return the name as a domain name, whatever the case and a trailing dot, or null when it is none
     */
    private static Name domainName(String name) {
        try {
            return name == null ? null : Name.fromString(name, Name.root);
        } catch (TextParseException e) {
            return null;
        }
    }

    /**
     * @param validatedNames the validated names of the client address, in the order of its PTR records
     * @param validatedDomains the same names, parsed, null for one that is no domain name
     * @param domain the current domain
     * @return %{p}, of RFC 7208 7.3: the domain when it is validated, else the first validated subdomain of it,
     *         else the first validated name, else "unknown"
     */
    private static String clientDomainOf(List<String> validatedNames, List<Name> validatedDomains, String domain) {
        if (validatedNames.isEmpty()) {
            return "unknown";
        }
        Name target = domainName(domain);
        if (target != null) {
            int exact = validatedDomains.indexOf(target);
            if (exact >= 0) {
                return validatedNames.get(exact);
            }
            for (int i = 0; i < validatedDomains.size(); i++) {
                Name validated = validatedDomains.get(i);
                if (validated != null && validated.subdomain(target)) {
                    return validatedNames.get(i);
                }
            }
        }
        return validatedNames.get(0);
    }

    private String ipAddress = ""; // also used for (i)<sending-host>

    private IPAddr parsedIpAddress;

    private boolean ipv6 = false;

    private String macroIpAddress = null; // (i), once needed

    private String mailFrom = ""; // (s)<responsible-sender>

    private String hostName = ""; // (h)<sender-domain>

    private String currentSenderPart = ""; // (l)

    private String currentDomain = ""; // (d)<current-domain>

    private String inAddress = "invalid"; // (v)

    private String clientDomain = null; // (p)

    private List<String> validatedClientNames = null; // the validated names of (p), once looked up

    private List<Name> validatedClientDomains = null; // the same names, parsed

    private String validatedClientDomain = null; // (p), chosen among them for validatedClientDomainTarget

    private String validatedClientDomainTarget = null;

    private String senderDomain = ""; // (o)

    private String readableIP = null; // (c)

    private String receivingDomain = null; // (r)

    private int currentDepth = 0;

    /**
     * The maximum mechanismn which are allowed to use
     */
    public static final int MAX_DEPTH = 10;

    /**
     * The default limit of void lookups, RFC 7208 4.6.4
     */
    public static final int DEFAULT_MAX_VOID_LOOKUPS = 2;

    private int voidLookups = 0;

    private int maxVoidLookups = DEFAULT_MAX_VOID_LOOKUPS;

    // the System.nanoTime() after which no lookup is made, when hasDeadline
    private long deadline;

    private boolean hasDeadline = false;

    private String explanation = null;

    private String currentResult = null;

    private boolean ignoreExplanation = false;
    
    private Map<String,Object> attributes = new HashMap<String,Object>();
    
    // not synchronized: a check runs on one thread at a time, as the rest of the session
    private final ArrayDeque<SPFChecker> checkers = new ArrayDeque<SPFChecker>();
    
    private String currentResultExpanded;
    
    /**
     * Build the SPFSession from the given parameters
     * 
     * @param mailFrom
     *            The emailaddress of the sender
     * @param heloDomain
     *            The helo provided by the sender
     * @param clientIP
     *            The ipaddress of the client
     * 
     */
    public SPFSession(String mailFrom, String heloDomain, String clientIP) {
        super();
        if (containsCRLF(mailFrom)) {
            throw new IllegalArgumentException("mailFrom must not contain CR or LF characters");
        }
        if (containsCRLF(heloDomain)) {
            throw new IllegalArgumentException("heloDomain must not contain CR or LF characters");
        }
        this.mailFrom = trimSpaces(mailFrom);
        this.hostName = trimSpaces(heloDomain);
       
        // an address holds no control character: String.trim gives the same address
        this.ipAddress = clientIP.trim();
        try {
            if (this.ipAddress.indexOf('%') < 0) {
                // parsed once for the check
                IPAddr address = IPAddr.getAddress(this.ipAddress);
                this.ipv6 = !address.isIPv4();
                if (!this.ipv6 && this.ipAddress.indexOf(':') >= 0) {
                    // IPv4-mapped: checked as the IPv4 address
                    this.ipAddress = address.getIPAddress();
                }
                this.parsedIpAddress = address;
                this.inAddress = this.ipv6 ? "ip6" : "in-addr";
            } else {
                // a zoned address (fe80::1%1, RFC 4007) is not global, so not IPv4-mapped: kept as given
                this.inAddress = IPAddr.getInAddress(this.ipAddress);
                this.ipv6 = true;
            }
        } catch (PermErrorException e) {
            // ip was not rfc conform
            this.setCurrentResultExpanded(e.getResult());
        }

        // if nullsender is used postmaster@helo will be used as email
        if (this.mailFrom.equals("")) {
            this.currentSenderPart = "postmaster";
            this.senderDomain = hostName;
            this.mailFrom = currentSenderPart + "@" + hostName;
        } else {
            // the last part between "@", not counting the empty ones at the end
            int end = this.mailFrom.length();
            while (end > 0 && this.mailFrom.charAt(end - 1) == '@') {
                end--;
            }
            int at = this.mailFrom.lastIndexOf('@', end - 1);
            // What to do when mailFrom is "@example.com" ?
            if (at >= 0) {
                this.senderDomain = this.mailFrom.substring(at + 1, end);
                this.currentSenderPart = this.mailFrom.substring(0, this.mailFrom.length() - senderDomain.length() - 1);
                if (this.currentSenderPart.length() == 0) {
                    this.currentSenderPart = "postmaster";
                }
            } else {
                this.currentSenderPart = "postmaster";
                this.senderDomain = this.mailFrom;
            }
        }
        this.currentDomain = this.senderDomain;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getCurrentSenderPart()
     */
    public String getCurrentSenderPart() {
        return currentSenderPart;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getMailFrom()
     */
    public String getMailFrom() {
        return mailFrom;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getHostName()
     */
    public String getHostName() {
        return hostName;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getCurrentDomain()
     */
    public String getCurrentDomain() {
        return currentDomain;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getInAddress()
     */
    public String getInAddress() {
        return inAddress;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getClientDomain()
     */
    public String getClientDomain() {
        if (clientDomain != null || validatedClientNames == null) {
            return clientDomain;
        }
        // chosen once for the current domain, which an include or a redirect changes
        String domain = getCurrentDomain();
        if (validatedClientDomain == null || !Objects.equals(domain, validatedClientDomainTarget)) {
            validatedClientDomain = clientDomainOf(validatedClientNames, validatedClientDomains, domain);
            validatedClientDomainTarget = domain;
        }
        return validatedClientDomain;
    }

    /**
     * Sets the validated names of the client address, %{p} then being chosen among them for the current domain
     * @param validatedClientNames the validated names, in the order of the PTR records, empty for "unknown"
     */
    void setValidatedClientNames(List<String> validatedClientNames) {
        List<Name> domains = new ArrayList<>(validatedClientNames.size());
        for (String name : validatedClientNames) {
            domains.add(domainName(name));
        }
        this.validatedClientNames = validatedClientNames;
        this.validatedClientDomains = domains;
        this.validatedClientDomain = null;
    }
    
    /**
     * Sets the calculated clientDomain
     * @param clientDomain the new clientDomain
     */
    public void setClientDomain(String clientDomain) {
        this.clientDomain = clientDomain;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getSenderDomain()
     */
    public String getSenderDomain() {
        return senderDomain;
    }

    /**
     * Get the ipAddress which was used to connect
     * 
     * @return ipAddres 
     */
    public String getIpAddress() {
        return ipAddress;
    }

    /**
     * @return true when the client address is an IPv6 address, that is not IPv4-mapped
     */
    public boolean isIPv6() {
        return ipv6;
    }

    /**
     * The client address, parsed once for the check: callers must not change its mask.
     *
     * @return the ipAddress, parsed
     * @throws PermErrorException when it is not a valid address
     */
    public IPAddr getParsedIpAddress() throws PermErrorException {
        if (parsedIpAddress == null) {
            parsedIpAddress = IPAddr.getAddress(ipAddress);
        }
        return parsedIpAddress;
    }
    
    /**
     * @see org.apache.james.jspf.core.MacroData#getMacroIpAddress()
     */
    public String getMacroIpAddress() {
        
        if (macroIpAddress == null) {
            macroIpAddress = ipAddress;
            if (ipv6) {
                try {
                    macroIpAddress = getParsedIpAddress().getNibbleFormat();
                } catch (PermErrorException e) {
                    // kept as given
                }
            }
        }
        return macroIpAddress;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getTimeStamp()
     */
    public long getTimeStamp() {
        return System.currentTimeMillis();
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getReadableIP()
     */
    public String getReadableIP() {
        if (readableIP == null) {
            readableIP = IPAddr.getReadableIP(ipAddress);
        }
        return readableIP;
    }

    /**
     * @see org.apache.james.jspf.core.MacroData#getReceivingDomain()
     */
    public String getReceivingDomain() {
        return receivingDomain;
    }
    
    /**
     * Sets the new receiving domain
     * 
     * @param receivingDomain the new receiving domain
     */
    public void setReceivingDomain(String receivingDomain) {
        this.receivingDomain = receivingDomain;
    }
    
    /**
     * Increase the current depth:
     * 
     * if we reach maximum calls we must throw a PermErrorException. See
     * SPF-RFC Section 10.1. Processing Limits
     */
    public void increaseCurrentDepth() throws PermErrorException {
        this.currentDepth++;
        if (currentDepth > MAX_DEPTH)
            throw new PermErrorException(
                    "Maximum mechanism/modifiers calls done: "
                        + currentDepth);
    }

    /**
     * Set the limit of void lookups, a negative limit for none
     *
     * @param maxVoidLookups the number of void lookups allowed
     */
    public void setMaxVoidLookups(int maxVoidLookups) {
        this.maxVoidLookups = maxVoidLookups;
    }

    /**
     * Count the answer of the lookup a term makes: a void lookup, NXDOMAIN or no answer, beyond the limit is a
     * PermErrorException. See RFC 7208 4.6.4
     *
     * @param records the answer of the lookup, null when the name does not exist
     */
    public void countVoidLookup(List<String> records) throws PermErrorException {
        if (records != null && !records.isEmpty()) {
            return;
        }
        voidLookups++;
        if (maxVoidLookups >= 0 && voidLookups > maxVoidLookups) {
            throw new PermErrorException("Maximum void lookups done: " + voidLookups);
        }
    }

    /**
     * Set the time the check may take from now: once it is spent, the next DNS lookup is a TempErrorException.
     * See RFC 7208 4.6.4
     *
     * @param timeBudgetMillis the time in milliseconds, 0 or less for no limit
     */
    public void setTimeBudget(long timeBudgetMillis) {
        this.hasDeadline = timeBudgetMillis > 0;
        this.deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeBudgetMillis);
    }

    /**
     * Called by the executors before each DNS lookup
     *
     * @throws TempErrorException once the time budget of the check is spent
     */
    public void checkTimeBudget() throws TempErrorException {
        if (hasDeadline && System.nanoTime() - deadline >= 0) {
            throw new TempErrorException("Time budget of the SPF check spent");
        }
    }

    /**
     * Set the currentDomain
     * 
     * @param domain The current used domain
     */
    public void setCurrentDomain(String domain) {
        this.currentDomain = domain;
    }

    /**
     * Set the explanation which will returned when a fail match
     * 
     * @param explanation
     *            This String is set as explanation
     */
    public void setExplanation(String explanation) {
        this.explanation = explanation;
    }

    /**
     * Get the explanation
     * 
     * @return explanation
     */
    public String getExplanation() {
        return explanation;
    }

    /**
     * Set the current result
     * 
     * @param result
     *            result
     */
    public void setCurrentResult(String result) {
        this.currentResult = result;
    }

    /**
     * Get the current result
     * 
     * @return current result
     */
    public String getCurrentResult() {
        return currentResult;
    }
    
    /**
     * Get set to true if the explanation should be ignored
     * 
     * @param ignoreExplanation true or false
     */
    public void setIgnoreExplanation(boolean ignoreExplanation) {
        this.ignoreExplanation = ignoreExplanation; 
    }
    
    /**
     * Return true if the explanation should be ignored
     * 
     * @return true of false
     */
    public boolean ignoreExplanation() {
        return ignoreExplanation;
    }
    
    /**
     * Retrieve a stored attribute
     * 
     * @param key the attribute key
     * @return the stored attribute
     */
    public Object getAttribute(String key) {
        return attributes.get(key);
    }
    
    /**
     * Sets a new attribute in the session
     * 
     * @param key attribute key
     * @param value the value for this attribute
     */
    public void setAttribute(String key, Object value) {
        this.attributes.put(key, value);
    }
    
    /**
     * Remove the attribute stored under the given key
     * 
     * @param key the key of the attribute
     * @return object the attribute which was stored with the key
     */
    public Object removeAttribute(String key) {
        return this.attributes.remove(key);
    }

    /**
     * Add the given SPFChecker on top of the stack
     * 
     * @param checker  
     */
    public void pushChecker(SPFChecker checker) {
        checkers.push(checker);
    }
    
    /**
     * Remove the SPFChecker on the top and return it. If no SPFChecker is left
     * null is returned
     * 
     * @return the last checker
     */
    public SPFChecker popChecker() {
        return checkers.poll();
    }

    public SPFChecker popChecker(Predicate<SPFChecker> predicate) {
        SPFChecker result = null;
        while (result == null) {
            if (checkers.isEmpty()) {
                return null;
            }
            SPFChecker checker = checkers.pop();
            if (predicate.test(checker)) {
                result = checker;
            }
        }
        return result;
    }



    /**
     * @param result
     */
    public void setCurrentResultExpanded(String result) {
        this.currentResultExpanded = result;
    }

    /**
     * @return current result converted/expanded
     */
    public String getCurrentResultExpanded() {
        return currentResultExpanded;
    }

    private static boolean containsCRLF(String s) {
        return s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0;
    }

    @Override
    public String toString() {
        return "SPFSession{" +
               "ipAddress='" + ipAddress + '\'' +
               ", mailFrom='" + mailFrom + '\'' +
               ", hostName='" + hostName + '\'' +
               ", currentSenderPart='" + currentSenderPart + '\'' +
               ", currentDomain='" + currentDomain + '\'' +
               ", inAddress='" + inAddress + '\'' +
               ", clientDomain='" + clientDomain + '\'' +
               ", senderDomain='" + senderDomain + '\'' +
               ", readableIP='" + readableIP + '\'' +
               ", receivingDomain='" + receivingDomain + '\'' +
               ", currentDepth=" + currentDepth +
               ", explanation='" + explanation + '\'' +
               ", currentResult='" + currentResult + '\'' +
               ", ignoreExplanation=" + ignoreExplanation +
               ", attributes=" + attributes +
               ", checkers=" + checkers +
               ", currentResultExpanded='" + currentResultExpanded + '\'' +
               '}';
    }
}