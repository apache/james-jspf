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


package org.apache.james.jspf.terms;


import org.apache.james.jspf.core.DNSLookupContinuation;
import org.apache.james.jspf.core.IPAddr;
import org.apache.james.jspf.core.Inet6Util;
import org.apache.james.jspf.core.SPF1Utils;
import org.apache.james.jspf.core.SPFSession;
import org.apache.james.jspf.core.exceptions.PermErrorException;

/**
 * This class represent the ip4 mechanism
 * 
 */
public class IP4Mechanism extends GenericMechanism {

    /**
     * ABNF: IP4 = "ip4" ":" ip4-network [ ip4-cidr-length ]
     */
    public static final String REGEX = "[iI][pP][4]" + "\\:" + "([0-9.]+)"
            + "(?:" + IP4_CIDR_LENGTH_REGEX + ")?";

    private IPAddr ip = null;

    /**
     * @see org.apache.james.jspf.core.SPFChecker#checkSPF(org.apache.james.jspf.core.SPFSession)
     */
    public DNSLookupContinuation checkSPF(SPFSession spfData) throws PermErrorException {
        // the client address under the mask of the network, compared as numbers
        boolean matches = getIp().matchesMasked(spfData.getParsedIpAddress());

        spfData.setAttribute(Directive.ATTRIBUTE_MECHANISM_RESULT, Boolean.valueOf(matches));
        
        return null;
    }

    /**
     * @see org.apache.james.jspf.terms.GenericMechanism#config(org.apache.james.jspf.terms.Configuration)
     */
    public synchronized void config(Configuration params) throws PermErrorException {
        if (params.groupCount() == 0) {
            throw new PermErrorException("Missing ip");
        }
        String ipString = params.group(1);
        if (!isValidAddress(ipString)) {
            throw new PermErrorException("Invalid Address: " + SPF1Utils.abbreviate(ipString));
        }
        int maskLength = getMaxCidr();
        if (params.groupCount() >= 2 && params.group(2) != null) {
            String maskLengthString = params.group(2);
            // the regex accepts any number of digits: more than 3 are invalid, and could overflow an int
            if (maskLengthString.length() > 3) {
                throw new PermErrorException("Invalid CIDR: " + SPF1Utils.abbreviate(maskLengthString));
            }
            maskLength = Integer.parseInt(maskLengthString);

            if (maskLength > getMaxCidr() || (maskLengthString.length() > 1 && maskLengthString.startsWith("0"))) {
                throw new PermErrorException("Invalid CIDR: " + SPF1Utils.abbreviate(maskLengthString));
            }
        }
        ip = createNetwork(ipString, maskLength);
    }

    /**
     * @param ipString the address of the network
     * @param maskLength its prefix length
     * @return the network
     * @throws PermErrorException if the address is not valid
     */
    protected IPAddr createNetwork(String ipString, int maskLength) throws PermErrorException {
        return IPAddr.getAddress(ipString, maskLength);
    }

    /**
     * @return true for an ip4-network of RFC 7208 12: four qnum, decimal numbers from 0 to 255 without a leading zero
     * @see org.apache.james.jspf.core.Inet6Util#isValidIPV4Address(String)
     */
    protected boolean isValidAddress(String ipString) {
        if (!Inet6Util.isValidIPV4Address(ipString)) {
            return false;
        }
        // RFC 7208 12: no leading zero
        for (int i = 0; i < ipString.length() - 1; i++) {
            boolean qnumStart = i == 0 || ipString.charAt(i - 1) == '.';
            if (qnumStart && ipString.charAt(i) == '0' && ipString.charAt(i + 1) != '.') {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns the max cidr for ip4
     * 
     * @return maxCidr The max cidr
     */
    protected int getMaxCidr() {
        return 32;
    }

    /**
     * @return Returns the ip.
     */
    protected synchronized IPAddr getIp() {
        return ip;
    }

    /**
     * @see java.lang.Object#toString()
     */
    public String toString() {
        if (getIp().getMaskLength() == getMaxCidr()) {
            return "ip4:"+getIp().getIPAddress();
        } else {
            return "ip4:"+getIp().getIPAddress()+"/"+getIp().getMaskLength();
        }
    }

}
