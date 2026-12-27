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


package org.apache.james.jspf.executor;

import org.apache.james.jspf.core.SPF1Utils;
import org.apache.james.jspf.core.SPFSession;
import org.apache.james.jspf.core.exceptions.SPFErrorConstants;


/**
 * This class is used to return the result of an SPF lookup.
 * 
 */
public class SPFResult  {

    /**
     * The atext characters of RFC 5322 3.2.3 other than letters and digits
     */
    private static final String ATEXT_SYMBOLS = "!#$%&'*+-/=?^_`{|}~";

    /**
     * @return true for a visible character: printable ASCII, or a non-ASCII one, as UTF-8 headers
     *         hold (RFC 6532 3.2), but no control character (C0, DEL, C1)
     */
    private static boolean isVisible(int c) {
        return (c > ' ' && c < 0x7F) || c >= 0xA0;
    }

    /**
     * @return true for an atext character of RFC 5322 3.2.3, or a non-ASCII one (RFC 6532 3.2) other
     *         than a control character
     */
    private static boolean isAtext(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || ATEXT_SYMBOLS.indexOf(c) >= 0 || c >= 0xA0;
    }

    /**
     * @return true for an RFC 5322 dot-atom-text: runs of atext separated by single dots, so neither
     *         empty nor starting or ending with a dot
     */
    private static boolean isDotAtom(String value) {
        boolean afterAtext = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '.' && afterAtext) {
                afterAtext = false;
            } else if (isAtext(c)) {
                afterAtext = true;
            } else {
                return false;
            }
        }
        return afterAtext;
    }

    /**
     * Write the value of a key-value pair of the header, a dot-atom or a quoted-string (RFC 7208 9.1):
     * as it is when it is a dot-atom, else as an RFC 5322 quoted-string, of which "\\" and "\"" become
     * quoted-pairs and characters that are neither visible nor white space are dropped. A mailbox ("@",
     * quoted in the examples of RFC 7208 9.1), an IPv6 address (":"), an address literal ("[") or a
     * domain ending with a dot is quoted.
     *
     * @param header The header the value is appended to
     * @param value The value, given by the SMTP client
     */
    private static void appendKeyValue(StringBuilder header, String value) {
        if (isDotAtom(value)) {
            header.append(value);
            return;
        }
        header.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                header.append('\\').append(c);
            } else if (isVisible(c) || c == ' ' || c == '\t') {
                header.append(c);
            }
        }
        header.append('"');
    }

    protected String headerTextAsString = "";

    protected final static String HEADER_NAME = "Received-SPF";
    
    protected String result = null;

    protected String explanation = null;
    
    protected SPFResult() {
        
    }
    
    /**
     * Construct SPFResult
     * 
     * @param spfSession the SPFSession
     */
    public SPFResult(SPFSession spfSession) {
        setSPFSession(spfSession);
    }
    
    /**
     * Initialize the result.
     * 
     * @param spfSession
     */
    protected void setSPFSession(SPFSession spfSession) {
        this.explanation = spfSession.getExplanation();
        this.result = spfSession.getCurrentResultExpanded();
        this.headerTextAsString = generateHeader(result, spfSession);
    }

    /**
     * Get the full SPF-Header (headername and headertext)
     * 
     * @return SPF-Header
     */
    public String getHeader() {
        return HEADER_NAME+": "+getHeaderText();
    }

    /**
     * Get the SPF-Headername
     * 
     * @return headername
     */
    public String getHeaderName() {
        return HEADER_NAME;
    }

    /**
     * Get SPF-Headertext
     * 
     * @return headertext
     */
    public String getHeaderText() {
        return headerTextAsString != null ? headerTextAsString : "";
    }

    /**
     * Generate a SPF-Result header
     * 
     * @param result The result we should use to generate the header
     */
    private String generateHeader(String result, SPFSession spfData) {

        String ipAddress = spfData.getIpAddress();
        String currentDomain = spfData.getCurrentDomain();
        String mailFrom = spfData.getMailFrom();
        String hostName = spfData.getHostName();
        // room for the fixed text and the values: only quoted-pairs can make it grow
        StringBuilder header = new StringBuilder(160 + 2 * ipAddress.length()
            + (currentDomain == null ? 4 : currentDomain.length()) + mailFrom.length() + hostName.length());

        if (result.equals(SPFErrorConstants.PASS_CONV)) {
            header.append(result).append(" (spfCheck: domain of ");
            appendComment(header, currentDomain);
            header.append(" designates ").append(ipAddress).append(" as permitted sender) ");
        } else if (result.equals(SPFErrorConstants.FAIL_CONV)) {
            header.append(result).append(" (spfCheck: domain of ");
            appendComment(header, currentDomain);
            header.append(" does not designate ").append(ipAddress).append(" as permitted sender) ");
        } else if (result.equals(SPFErrorConstants.NEUTRAL_CONV)
                || result.equals(SPFErrorConstants.NONE_CONV)) {
            header.append(result).append(" (spfCheck: ").append(ipAddress)
                .append(" is neither permitted nor denied by domain of ");
            appendComment(header, currentDomain);
            header.append(") ");
        } else if (result.equals(SPFErrorConstants.SOFTFAIL_CONV)) {
            header.append(result).append(" (spfCheck: transitioning domain of ");
            appendComment(header, currentDomain);
            header.append(" does not designate ").append(ipAddress).append(" as permitted sender) ");
        } else if (result.equals(SPFErrorConstants.PERM_ERROR_CONV)) {
            header.append(result).append(" (spfCheck: Error in processing SPF Record) ");
        } else if (result.equals(SPFErrorConstants.TEMP_ERROR_CONV)) {
            header.append(result).append(" (spfCheck: Error in retrieving data from DNS) ");
        } else {
            return "";
        }

        header.append("client-ip=");
        appendKeyValue(header, ipAddress);
        header.append("; envelope-from=");
        appendKeyValue(header, mailFrom);
        header.append("; helo=");
        appendKeyValue(header, hostName);
        return header.append(';').toString();
    }

    /**
     * Escape a value written inside the comment of the header: "(", ")" and
     * "\\" become RFC 5322 quoted-pairs, and characters that are neither
     * ctext nor space are dropped, so that the value cannot close the comment.
     *
     * @param header The header the value is appended to
     * @param value The value to escape, possibly taken from DNS
     */
    private static void appendComment(StringBuilder header, String value) {
        if (value == null) {
            header.append("null");
            return;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '(' || c == ')' || c == '\\') {
                header.append('\\').append(c);
            } else if (c >= ' ' && c <= '~') {
                header.append(c);
            }
        }
    }

    /**
     * Get the result string
     * 
     * @see SPF1Utils
     * @return result
     */
    public String getResult() {
        return result;
    }

    /**
     * Get the explanation string
     * If no explanation exists return the empty string
     * 
     * @return explanation
     */
    public String getExplanation() {
        return explanation != null ? explanation : "";
    }
    
    
}
