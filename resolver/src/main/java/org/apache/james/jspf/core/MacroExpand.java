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

/**
 * This Class is used to convert all macros which can used in SPF-Records to the
 * right values!
 * 
 */

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.List;

import org.apache.james.jspf.core.exceptions.NeutralException;
import org.apache.james.jspf.core.exceptions.NoneException;
import org.apache.james.jspf.core.exceptions.PermErrorException;
import org.apache.james.jspf.core.exceptions.TempErrorException;
import org.apache.james.jspf.core.exceptions.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class MacroExpand {
    private static final Logger LOGGER = LoggerFactory.getLogger(MacroExpand.class);

    /**
     * The macro-letters of an explanation that a domain-spec may not use
     */
    private static final String EXPLANATION_ONLY_LETTERS = "crtCRT";

    private DNSService dnsProbe;

    public static final boolean EXPLANATION = true;
    
    public static final boolean DOMAIN = false;

    /**
     * The longest expanded explanation: an SMTP reply line is at most 512 octets (RFC 5321 4.5.3.1.5). A longer
     * one is a permerror, so that the check goes on as without explanation (RFC 7208 6.2), and its expansion
     * stops there instead of growing each macro of a DNS answer of up to 64 KB into megabytes.
     */
    public static final int MAX_EXPLANATION_LENGTH = 1000;

    /**
     * The shortest tail of an expanded domain-spec kept while expanding, before its truncation to 253 characters
     * (RFC 7208 7.3): far above what the macros of a legitimate domain-spec give. Past twice this length, the left
     * part of the expansion is dropped, as the truncation would drop it, instead of growing each macro of a record of
     * up to 64 KB into the whole HELO or sender. When the kept tail has no dot in its last 254 characters, the
     * truncation keeps it whole: this is an invalid name, as the part after the last dot of the whole expansion is.
     */
    public static final int MAX_EXPANDED_DOMAIN_LENGTH = 8192;

    /**
     * The most characters the macros of one domain-spec or explanation may handle: each macro counts the length of
     * its value, which it splits, reverses and URL-encodes whole, and the length of what it expands into. This leaves
     * room for a dozen URL-encoded macros of the longest HELO or sender an SMTP line carries. A domain-spec that needs
     * more is a permerror, and its expansion stops there instead of handling the whole HELO or sender for each macro
     * of a record of up to 64 KB.
     */
    public static final int MAX_DOMAIN_EXPANSION_WORK = 1 << 20;
    
    /**
     * A domain-spec of a valid syntax whose macros do not expand into a domain, as when the values they take are too
     * long or hold CR or LF characters
     */
    public static class ExpandedValueException extends PermErrorException {

        private static final long serialVersionUID = 6302447391216870541L;

        public ExpandedValueException(String message) {
            super(message);
        }

    }

    /**
     * The characters the macros of one expansion handled so far
     */
    private static final class ExpansionWork {
        private int characters;

        void add(int count) throws ExpandedValueException {
            characters += count;
            if (characters > MAX_DOMAIN_EXPANSION_WORK) {
                throw new ExpandedValueException("Macros expanded into more than " + MAX_DOMAIN_EXPANSION_WORK + " characters");
            }
        }
    }

    public static class RequireClientDomainException extends Exception {

        private static final long serialVersionUID = 3834282981657676530L;

    }

    /**
     * @param digits the DIGIT transformer of a macro, of any length
     * @return its value, Integer.MAX_VALUE for a larger one: more parts than there are means all of
     *         them (RFC 7208 7.1)
     */
    private static int parseDigitTransformer(String digits) {
        int zeros = 0;
        while (zeros < digits.length() && digits.charAt(zeros) == '0') {
            zeros++;
        }
        String value = digits.substring(zeros);
        if (value.length() > 9) {
            return Integer.MAX_VALUE;
        }
        return value.isEmpty() ? 0 : Integer.parseInt(value);
    }

    /**
     * The PTR names of the client address left to validate, for %{p}
     */
    private static final String ATTRIBUTE_MACRO_EXPAND_PTR_NAMES = "MacroExpand.ptrNames";

    /**
     * The PTR names of the client address validated so far, for %{p}
     */
    private static final String ATTRIBUTE_MACRO_EXPAND_VALIDATED = "MacroExpand.validated";

    /**
     * @return the PTR names of the client address validated so far
     */
    @SuppressWarnings("unchecked")
    private static List<String> validatedNames(SPFSession session) {
        return (List<String>) session.getAttribute(ATTRIBUTE_MACRO_EXPAND_VALIDATED);
    }

    /**
     * @return true when one of the addresses is the client address
     * @throws PermErrorException when the client address does not parse
     */
    private static boolean hasClientAddress(List<String> addresses, SPFSession session) throws PermErrorException {
        String client = IPAddr.getAddress(session.getIpAddress()).toString();
        for (String address : addresses) {
            try {
                if (client.equals(IPAddr.getAddress(address).toString())) {
                    return true;
                }
            } catch (PermErrorException e) {
                // no address: not the client one
            }
        }
        return false;
    }

    /**
     * @return the lookup of the addresses of the next PTR name to validate, or null when none is left: the
     *         session then holds the validated names
     */
    @SuppressWarnings("unchecked")
    private static DNSLookupContinuation validateNextPtrName(SPFSession session) {
        List<String> names = (List<String>) session.getAttribute(ATTRIBUTE_MACRO_EXPAND_PTR_NAMES);
        int type = session.isIPv6() ? DNSRequest.AAAA : DNSRequest.A;
        while (!names.isEmpty()) {
            String name = names.remove(0);
            try {
                DNSRequest request = new DNSRequest(name, type);
                session.setAttribute(ATTRIBUTE_MACRO_EXPAND_CHECKED_RECORD, name);
                return new DNSLookupContinuation(request, new AResponseListener());
            } catch (NoneException e) {
                // no domain name: not validated
            }
        }
        session.setValidatedClientNames(validatedNames(session));
        return null;
    }

    /**
     * Construct MacroExpand
     * 
     * @param dnsProbe the dns service to use
     */
    public MacroExpand(DNSService dnsProbe) {
        this.dnsProbe = dnsProbe;
    }
    

    /**
     * The addresses of a PTR name of the client address: the name is validated when one is the client address
     * (RFC 7208 5.5). A DNS error of the lookup skips the name.
     */
    private static final class AResponseListener implements
            SPFCheckerDNSResponseListener {
        
        /**
         * @see org.apache.james.jspf.core.SPFCheckerDNSResponseListener#onDNSResponse(org.apache.james.jspf.core.DNSResponse, org.apache.james.jspf.core.SPFSession)
         */
        public DNSLookupContinuation onDNSResponse(DNSResponse response, SPFSession session)
                throws PermErrorException, NoneException, TempErrorException,
                NeutralException {
            try {
                List<String> addresses = response.getResponse();
                if (addresses != null && hasClientAddress(addresses, session)) {
                    validatedNames(session).add((String) session.getAttribute(ATTRIBUTE_MACRO_EXPAND_CHECKED_RECORD));
                }
            } catch (TimeoutException e) {
                // RFC 7208 5.5: "that domain name is skipped and the search continues"
            } catch (PermErrorException e) {
                // a client address that does not parse: no validated name, "unknown"
                session.setValidatedClientNames(new ArrayList<>());
                return null;
            }
            return validateNextPtrName(session);
        }
    }

    /**
     * The PTR names of the client address: the first ones, up to the record limit of the DNS service (RFC 7208
     * 4.6.4), are validated in turn, once for the session, which chooses %{p} among the validated ones for each
     * domain (RFC 7208 7.3). A DNS error of the lookup makes %{p} "unknown".
     */
    private static final class PTRResponseListener implements
            SPFCheckerDNSResponseListener {

        private final int recordLimit;

        /**
         * @param recordLimit the number of names validated at most, 0 for all of them
         */
        private PTRResponseListener(int recordLimit) {
            this.recordLimit = recordLimit;
        }

        /**
         * @see org.apache.james.jspf.core.SPFCheckerDNSResponseListener#onDNSResponse(org.apache.james.jspf.core.DNSResponse, org.apache.james.jspf.core.SPFSession)
         */
        public DNSLookupContinuation onDNSResponse(DNSResponse response, SPFSession session)
                throws PermErrorException, NoneException, TempErrorException,
                NeutralException {

            try {
                List<String> names = response.getResponse();

                if (names != null && names.size() > 0) {
                    int validated = recordLimit > 0 ? Math.min(recordLimit, names.size()) : names.size();
                    session.setAttribute(ATTRIBUTE_MACRO_EXPAND_PTR_NAMES, new ArrayList<>(names.subList(0, validated)));
                    session.setAttribute(ATTRIBUTE_MACRO_EXPAND_VALIDATED, new ArrayList<String>());
                    return validateNextPtrName(session);
                }
            } catch (TimeoutException e) {
                // just return the default "unknown".
            }
                    
            session.setValidatedClientNames(new ArrayList<>());
            return null;

        }
    }

    private static final String ATTRIBUTE_MACRO_EXPAND_CHECKED_RECORD = "MacroExpand.checkedRecord";

    /**
     * @return true when the input may hold a %{p} macro: always when it does
     */
    private static boolean usesClientDomain(String input) {
        return input.contains("%{p") || input.contains("%{P");
    }

    /**
     * Look up the PTR names of the client address when a %{p} of the input needs them. That lookup counts
     * against the limit of DNS-querying terms, except for an explanation.
     *
     * @see #checkExpand(String, SPFSession, boolean, boolean)
     */
    public DNSLookupContinuation checkExpand(String input, SPFSession session, boolean isExplanation) throws PermErrorException, NoneException {
        return checkExpand(input, session, isExplanation, !isExplanation);
    }

    /**
     * Look up the PTR names of the client address when a %{p} of the input needs them. The input is not expanded
     * otherwise: a syntax error of it is raised by its expansion.
     *
     * @param input the domain-spec or explanation to be expanded
     * @param session the session
     * @param isExplanation true for an explanation
     * @param countsLookup true when the PTR lookup counts against the limit of 10 DNS-querying terms (RFC 7208
     *        4.6.4): for the terms that query DNS, not for exp=, looked up after the check
     * @return the PTR lookup, or null when the input can be expanded
     * @throws PermErrorException also when that PTR lookup goes past the limit
     */
    public DNSLookupContinuation checkExpand(String input, SPFSession session, boolean isExplanation, boolean countsLookup) throws PermErrorException, NoneException {
        if (input != null && usesClientDomain(input) && session.getClientDomain() == null) {
            String host = this.expand(input, session, isExplanation);
            if (host == null) {
                if (countsLookup) {
                    // RFC 7208 4.6.4: "the number of "PTR" resource records queried is included in the overall limit"
                    session.increaseCurrentDepth();
                }
                return new DNSLookupContinuation(new DNSRequest(IPAddr
                        .getAddress(session.getIpAddress()).getReverseIP(),
                        DNSRequest.PTR), new PTRResponseListener(dnsProbe != null ? dnsProbe.getRecordLimit() : 0));
            }
        }
        return null;
    }
    
    public String expand(String input, MacroData macroData, boolean isExplanation) throws PermErrorException {
        try {
            if (isExplanation) {
                return expandExplanation(input, macroData);
            } else {
                return expandDomain(input, macroData);
            }
        } catch (RequireClientDomainException e) {
            return null;
        }
    }

    /**
     * This method expand the given a explanation
     * 
     * @param input
     *            The explanation which should be expanded
     * @return expanded The expanded explanation
     * @throws PermErrorException
     *             Get thrown if invalid macros are used
     * @throws RequireClientDomain 
     */
    private String expandExplanation(String input, MacroData macroData) throws PermErrorException, RequireClientDomainException {

        LOGGER.debug("Start do expand explanation: {}", input);

        String[] parts = input.split(" ");
        StringBuilder res = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) res.append(" ");
            res.append(expandMacroString(parts[i], macroData, true));
            checkExplanationLength(res.length());
        }
        LOGGER.debug("Done expand explanation: {}", res);
        
        return res.toString();
    }

    /**
     * This method expand the given domain. So all known macros get replaced
     * 
     * @param input
     *            The domain which should be expand
     * @return expanded The domain with replaced macros
     * @throws PermErrorException
     *             This get thrown if invalid macros are used
     * @throws RequireClientDomain 
     */
    private String expandDomain(String input, MacroData macroData) throws PermErrorException, RequireClientDomainException {

        LOGGER.debug("Start expand domain: {}", input);

        if (!isDomainSpec(input)) {
            throw new PermErrorException("Invalid DomainSpec: " + SPF1Utils.abbreviate(input));
        }

        String domainName = expandMacroString(input, macroData, false);
        if (domainName.indexOf('\r') >= 0 || domainName.indexOf('\n') >= 0) {
            throw new ExpandedValueException("Macro-expanded domain contains illegal CR or LF characters");
        }
        domainName = truncate(domainName);

        LOGGER.debug("Domain expanded: {}", domainName);
        
        return domainName;
    }

    /**
     * Reduce a domain name to 253 characters at most, not counting a trailing dot, deleting subdomains from left
     * (RFC 7208 7.3): at once, after the first dot that leaves at most that many, or else after the last dot. The name
     * is in its text form: an escaped character counts for one, and an escaped dot separates no labels.
     */
    private static String truncate(String domainName) {
        if (domainName.length() <= 253) {
            return domainName;
        }
        int remaining = 0;
        boolean endsWithDot = false;
        for (int i = 0; i < domainName.length(); i = SPF1Utils.nextNameCharacter(domainName, i)) {
            endsWithDot = domainName.charAt(i) == '.';
            remaining++;
        }
        int maxLength = endsWithDot ? 254 : 253;
        int start = 0;
        int startRemaining = remaining;
        for (int i = 0; i < domainName.length() && startRemaining > maxLength; i = SPF1Utils.nextNameCharacter(domainName, i)) {
            remaining--;
            if (domainName.charAt(i) == '.') {
                start = i + 1;
                startRemaining = remaining;
            }
        }
        return domainName.substring(start);
    }

    /**
     * Expand the given String
     * 
     * @param input
     *            The inputString which should get expanded
     * @return expanded The expanded given String
     * @throws PermErrorException
     *             This get thrown if invalid macros are used
     * @throws RequireClientDomain 
     */
    private String expandMacroString(String input, MacroData macroData, boolean isExplanation) throws PermErrorException, RequireClientDomainException {

        // ABNF: macro-string = *( macro-expand / macro-literal ), walked by hand: a regex find per
        // macro-literal cost a Matcher.find and a String per character of every target
        StringBuilder decodedValue = null;
        ExpansionWork work = new ExpansionWork();
        int pos = 0;
        while (pos < input.length()) {
            int macro = input.indexOf('%', pos);
            int literalsEnd = macro < 0 ? input.length() : macro;
            checkMacroLiterals(input, pos, literalsEnd);
            if (macro < 0) {
                if (decodedValue == null) {
                    // no macro-expand: the input is its own expansion
                    return input;
                }
                decodedValue.append(input, pos, literalsEnd);
                break;
            }
            if (decodedValue == null) {
                decodedValue = new StringBuilder(input.length() + 32);
            }
            decodedValue.append(input, pos, literalsEnd);
            int lengthBefore = decodedValue.length();
            pos = expandMacro(input, macro, decodedValue, macroData, isExplanation, work);
            work.add(decodedValue.length() - lengthBefore);
            if (isExplanation) {
                checkExplanationLength(decodedValue.length());
            } else {
                dropLeftOfExpandedDomain(decodedValue);
            }
        }

        return decodedValue == null ? input : decodedValue.toString();
    }

    /**
     * Only the right-most labels of a domain-spec survive its truncation (RFC 7208 7.3), which keeps its last 254
     * characters, of at most 4 each once escaped: past twice MAX_EXPANDED_DOMAIN_LENGTH, drop the left part of the
     * expansion now, down to MAX_EXPANDED_DOMAIN_LENGTH, so that each character is moved at most once on average
     */
    private static void dropLeftOfExpandedDomain(StringBuilder decodedValue) throws PermErrorException {
        if (decodedValue.length() > 2 * MAX_EXPANDED_DOMAIN_LENGTH) {
            int excess = decodedValue.length() - MAX_EXPANDED_DOMAIN_LENGTH;
            int backslashes = 0;
            while (backslashes < excess && decodedValue.charAt(excess - 1 - backslashes) == '\\') {
                backslashes++;
            }
            // not between a backslash and the character it escapes
            excess += backslashes % 2;
            for (int i = 0; i < excess; i++) {
                char c = decodedValue.charAt(i);
                if (c == '\r' || c == '\n') {
                    throw new ExpandedValueException("Macro-expanded domain contains illegal CR or LF characters");
                }
            }
            decodedValue.delete(0, excess);
        }
    }

    private static void checkExplanationLength(int length) throws PermErrorException {
        if (length > MAX_EXPLANATION_LENGTH) {
            throw new PermErrorException("Expanded explanation longer than " + MAX_EXPLANATION_LENGTH + " characters");
        }
    }

    private static boolean isMacroLiteral(char c) {
        return c >= 0x21 && c <= 0x7e && c != '%';
    }

    /**
     * ABNF: domain-spec = macro-string domain-end, with domain-end = ( "." toplabel [ "." ] ) / macro-expand
     *
     * The language of SPFTermsRegexps.DOMAIN_SPEC_REGEX, read in one pass without a regex.
     */
    static boolean isDomainSpec(String input) {
        int length = input.length();
        int pos = 0;
        // the start of the macro-literals after the last macro-expand
        int literalsStart = 0;
        while (pos < length) {
            char c = input.charAt(pos);
            if (c == '%') {
                pos = macroExpandEnd(input, pos);
                if (pos < 0) {
                    return false;
                }
                literalsStart = pos;
            } else if (isMacroLiteral(c)) {
                pos++;
            } else {
                return false;
            }
        }
        if (length > 0 && literalsStart == length) {
            // ends with a macro-expand
            return true;
        }
        int end = input.endsWith(".") ? length - 1 : length;
        int dot = input.lastIndexOf('.', end - 1);
        return dot >= literalsStart && isTopLabel(input, dot + 1, end);
    }

    /**
     * @return the position after the macro-expand at start, or -1 when there is none
     */
    private static int macroExpandEnd(String input, int start) {
        if (start + 1 >= input.length()) {
            return -1;
        }
        switch (input.charAt(start + 1)) {
            case '%':
            case '_':
            case '-':
                return start + 2;
            case '{':
                int end = macroCellEnd(input, start + 2);
                return end < 0 ? -1 : end + 1;
            default:
                return -1;
        }
    }

    /**
     * ABNF: toplabel = ( *alphanum ALPHA *alphanum ) / ( 1*alphanum "-" *( alphanum / "-" ) alphanum ): letters,
     * digits and "-", with at least one letter or "-", and no "-" at an end
     */
    private static boolean isTopLabel(String input, int start, int end) {
        if (start >= end || input.charAt(start) == '-' || input.charAt(end - 1) == '-') {
            return false;
        }
        boolean onlyDigits = true;
        for (int i = start; i < end; i++) {
            char c = input.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
                onlyDigits = false;
            } else if (c < '0' || c > '9') {
                return false;
            }
        }
        return !onlyDigits;
    }

    /**
     * ABNF: macro-literal = %x21-24 / %x26-7E
     *
     * @throws PermErrorException when a character of input, from start to end, is not a macro-literal
     */
    private static void checkMacroLiterals(String input, int start, int end) throws PermErrorException {
        for (int i = start; i < end; i++) {
            if (!isMacroLiteral(input.charAt(i))) {
                throw new PermErrorException("Invalid macro-literal at " + i + ": " + SPF1Utils.abbreviate(input));
            }
        }
    }

    /**
     * ABNF: macro-expand = ( "%{" macro-letter transformers *delimiter "}" ) / "%%" / "%_" / "%-"
     *
     * The macro-letters of an explanation are accepted here for a domain too: replaceCell rejects
     * the ones a domain may not use.
     *
     * @param input the macro-string
     * @param start the position of the "%" of the macro-expand
     * @param out where the expansion is appended
     * @return the position after the macro-expand
     * @throws PermErrorException when there is no valid macro-expand at start
     */
    private int expandMacro(String input, int start, StringBuilder out, MacroData macroData, boolean isExplanation,
            ExpansionWork work) throws PermErrorException, RequireClientDomainException {
        if (start + 1 >= input.length()) {
            throw new PermErrorException("Invalid macro-expand at " + start + ": " + SPF1Utils.abbreviate(input));
        }
        switch (input.charAt(start + 1)) {
            /*
             * From RFC4408:
             *
             * A literal "%" is expressed by "%%".
             *   "%_" expands to a single " " space.
             *   "%-" expands to a URL-encoded space, viz., "%20".
             */
            case '%':
                out.append('%');
                return start + 2;
            case '_':
                out.append(' ');
                return start + 2;
            case '-':
                out.append("%20");
                return start + 2;
            case '{':
                int end = macroCellEnd(input, start + 2);
                if (end < 0) {
                    throw new PermErrorException("Invalid macro-expand at " + start + ": " + SPF1Utils.abbreviate(input));
                }
                replaceCell(input, start + 2, end, macroData, isExplanation, work, out);
                return end + 1;
            default:
                throw new PermErrorException("Invalid macro-expand at " + start + ": " + SPF1Utils.abbreviate(input));
        }
    }

    /**
     * ABNF: macro-letter transformers *delimiter "}", with transformers = *DIGIT [ "r" ]
     *
     * @return the position of the closing "}", or -1 when there is no such macro cell at start
     */
    private static int macroCellEnd(String input, int start) {
        int i = start;
        if (i >= input.length() || "rctlsodipvhRCTLSODIPVH".indexOf(input.charAt(i)) < 0) {
            return -1;
        }
        i++;
        while (i < input.length() && input.charAt(i) >= '0' && input.charAt(i) <= '9') {
            i++;
        }
        if (i < input.length() && input.charAt(i) == 'r') {
            i++;
        }
        while (i < input.length() && ".-+,/_=".indexOf(input.charAt(i)) >= 0) {
            i++;
        }
        if (i < input.length() && input.charAt(i) == '}') {
            return i;
        }
        return -1;
    }

    /**
     * Expand a macro, whose syntax macroCellEnd() checked
     *
     * @param input
     *            The macro-string
     * @param start
     *            The position of its macro-letter
     * @param end
     *            The position of its closing "}"
     * @param out
     *            Where the expansion of the macro is appended
     * @throws PermErrorException
     *             Get thrown if an error in processing happen
     * @throws RequireClientDomain 
     */
    private void replaceCell(String input, int start, int end, MacroData macroData, boolean isExplanation, ExpansionWork work,
            StringBuilder out) throws PermErrorException, RequireClientDomainException {

        char letter = input.charAt(start);
        if (!isExplanation && EXPLANATION_ONLY_LETTERS.indexOf(letter) >= 0) {
            throw new PermErrorException("MacroLetter not found: " + SPF1Utils.abbreviate(input.substring(start, end)));
        }
        String variable = matchMacro(letter, macroData);
        if (letter >= 'A' && letter <= 'Z') {
            variable = encodeURL(variable);
        } else if (!isExplanation) {
            // the current domain and the PTR names, read by dnsjava, are already in the text form of a domain name
            variable = letter == 'd' || letter == 'p' ? escapeDelimitersInDecimal(variable) : escapeBackslashes(variable);
        }
        // the whole value is split, reversed and encoded, whatever part of it the macro keeps
        work.add(variable.length());

        // the number of parts to keep
        int pos = start + 1;
        while (input.charAt(pos) >= '0' && input.charAt(pos) <= '9') {
            pos++;
        }
        int keptParts = Integer.MAX_VALUE;
        if (pos > start + 1) {
            keptParts = parseDigitTransformer(input.substring(start + 1, pos));
            if (keptParts == 0) {
                throw new PermErrorException(
                        "Digit transformer must be non-zero");
            }
        }
        boolean isReversed = input.charAt(pos) == 'r';
        if (isReversed) {
            pos++;
        }
        String delimiters = pos < end ? input.substring(pos, end) : ".";

        if (isReversed) {
            appendReversedParts(out, variable, delimiters, keptParts);
        } else {
            appendParts(out, variable, delimiters, keptParts);
        }
    }

    /**
     * Get the value for the given macro like descripted in the RFC
     * 
     * @param macro
     *            The macro we want to get the value for
     * @return rValue The value for the given macro
     * @throws PermErrorException
     *             Get thrown if the given variable is an unknown macro
     * @throws RequireClientDomain requireClientDomain if the client domain is needed
     *             and not yet resolved.
     */
    private String matchMacro(char macro, MacroData macroData) throws PermErrorException, RequireClientDomainException {

        String rValue = null;

        switch (macro) {
            case 'i':
            case 'I':
                rValue = macroData.getMacroIpAddress();
                break;
            case 's':
            case 'S':
                rValue = macroData.getMailFrom();
                break;
            case 'h':
            case 'H':
                rValue = macroData.getHostName();
                break;
            case 'l':
            case 'L':
                rValue = macroData.getCurrentSenderPart();
                break;
            case 'd':
            case 'D':
                rValue = macroData.getCurrentDomain();
                break;
            case 'v':
            case 'V':
                rValue = macroData.getInAddress();
                break;
            case 't':
            case 'T':
                rValue = Long.toString(macroData.getTimeStamp());
                break;
            case 'c':
            case 'C':
                rValue = macroData.getReadableIP();
                break;
            case 'p':
            case 'P':
                rValue = macroData.getClientDomain();
                if (rValue == null) {
                    throw new RequireClientDomainException();
                }
                break;
            case 'o':
            case 'O':
                rValue = macroData.getSenderDomain();
                break;
            case 'r':
            case 'R':
                rValue = receivingDomain(macroData);
                break;
            default:
                break;
        }

        if (rValue == null) {
            throw new PermErrorException("Unknown command : " + macro);

        } else {
            LOGGER.debug("Used macro: {} replaced with: {}", macro, rValue);

            return rValue;
        }
    }

    private String receivingDomain(MacroData macroData) {
        String receivingDomain = macroData.getReceivingDomain();
        if (receivingDomain == null) {
            receivingDomain = "unknown";
            List<String> dNames = dnsProbe.getLocalDomainNames();

            for (int i = 0; i < dNames.size(); i++) {
                // check if the domainname is a FQDN
                if (SPF1Utils.checkFQDN(dNames.get(i).toString())) {
                    receivingDomain = dNames.get(i).toString();
                    if (macroData instanceof SPFSession) {
                        ((SPFSession) macroData).setReceivingDomain(receivingDomain);
                    }
                    break;
                }
            }
        }
        return receivingDomain;
    }

    /**
     * Append the right-most parts of a value, joined with dots. The empty parts between two delimiters, or at the end,
     * are kept (RFC 7208 7.3), not the ones the expansion would start with.
     *
     * @param out
     *            Where the parts are appended
     * @param value
     *            The value, split into parts at each delimiter
     * @param delimiters
     *            The delimiters
     * @param keptParts
     *            The number of parts to append, all of them when there are less
     */
    static void appendParts(StringBuilder out, String value, String delimiters, int keptParts) {
        int start = value.length();
        for (int parts = 0; start > 0; start--) {
            if (delimiters.indexOf(value.charAt(start - 1)) >= 0 && ++parts == keptParts) {
                break;
            }
        }
        int expansionStart = out.length();
        for (int i = start; i < value.length(); i++) {
            char c = value.charAt(i);
            if (delimiters.indexOf(c) < 0) {
                out.append(c);
            } else if (out.length() > expansionStart) {
                out.append('.');
            }
        }
    }

    /**
     * Append the parts of a value as {@link #appendParts} does, once their order is reversed
     */
    static void appendReversedParts(StringBuilder out, String value, String delimiters, int keptParts) {
        // the right-most parts, once reversed, are the first ones
        int end = 0;
        for (int parts = 0; end < value.length(); end++) {
            if (delimiters.indexOf(value.charAt(end)) >= 0 && ++parts == keptParts) {
                break;
            }
        }
        int expansionStart = out.length();
        int partEnd = end;
        for (int i = end - 1; i >= -1; i--) {
            if (i < 0 || delimiters.indexOf(value.charAt(i)) >= 0) {
                if (out.length() > expansionStart) {
                    out.append('.');
                }
                out.append(value, i + 1, partEnd);
                partEnd = i;
            }
        }
    }

    /**
     * The expansion of a domain-spec is read as a domain name in its text form (RFC 1035 5.1), where a "\\" escapes the
     * next character: escaped itself, it stays a character of its label, and each dot of the expansion separates two
     * labels (RFC 7208 7.3).
     */
    private static String escapeBackslashes(String value) {
        return value.indexOf('\\') < 0 ? value : value.replace("\\", "\\\\");
    }

    /**
     * @param name a domain name in its text form
     * @return the same name, where an escaped delimiter, as in "\\.", is written "\\DDD": it does not split the name
     */
    private static String escapeDelimitersInDecimal(String name) {
        if (name.indexOf('\\') < 0) {
            return name;
        }
        StringBuilder result = new StringBuilder(name.length() + 8);
        int next;
        for (int i = 0; i < name.length(); i = next) {
            next = SPF1Utils.nextNameCharacter(name, i);
            if (next == i + 2 && ".-+,/_=".indexOf(name.charAt(i + 1)) >= 0) {
                // each of them has a code of two digits
                result.append("\\0").append((int) name.charAt(i + 1));
            } else {
                result.append(name, i, next);
            }
        }
        return result.toString();
    }

    /**
     * Encode the given URL to UTF-8
     * 
     * @param data
     *            url to encode
     * @return encoded URL
     */
    private String encodeURL(String data) {

        try {
            // TODO URLEncoder method is not RFC2396 compatible, known
            // difference
            // is Space character gets converted to "+" rather than "%20"
            // Is there anything else which is not correct with URLEncoder?
            // Couldn't find a RFC2396 encoder
            data = URLEncoder.encode(data, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            // This shouldn't happen ignore it!
        }

        // workaround for the above descripted problem
        return data.replace("+", "%20");

    }

}
