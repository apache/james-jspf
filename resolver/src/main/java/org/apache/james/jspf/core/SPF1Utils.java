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

import org.apache.james.jspf.core.exceptions.SPFErrorConstants;


/**
 * 
 * Class that offer static methods to convert SPF Results and contains all
 * possible results as static Strings.
 *
 */

public class SPF1Utils {

    public static final String DEFAULT_EXPLANATION = "http://www.openspf.org/why.html?sender=%{S}&ip=%{I}";
    public static final String BEST_GUESS_RECORD = "v=spf1 a/24 mx/24 ptr ?all";
    public static final String ATTRIBUTE_SPF1_RECORD = "SPF.SPF1Record";

    /**
     * Convert raw SPF results to SPF names
     * 
     * @param result The result which should converted
     * @return coverted result
     */
    public static String resultToName(String result) {

        if (result.equals(SPF1Constants.PASS)) {
            return SPFErrorConstants.PASS_CONV;
        } else if (result.equals(SPF1Constants.FAIL)) {
            return SPFErrorConstants.FAIL_CONV;
        } else if (result.equals(SPF1Constants.NEUTRAL)) {
            return SPFErrorConstants.NEUTRAL_CONV;
        } else if (result.equals(SPF1Constants.SOFTFAIL)) {
            return SPFErrorConstants.SOFTFAIL_CONV;
        } else {
            return SPFErrorConstants.NEUTRAL_CONV;
        }

    }

    /**
     * The longest part of a value quoted in a message
     */
    private static final int MAX_QUOTED_LENGTH = 100;

    /**
     * @param value a value to quote in a message, as a part of a record
     * @return the value, or its first 100 characters and "..." when it is longer
     */
    public static String abbreviate(String value) {
        return abbreviate(value, MAX_QUOTED_LENGTH);
    }

    /**
     * @param value a value
     * @param maxLength the longest length kept
     * @return the value, or its first maxLength characters and "..." when it is longer
     */
    public static String abbreviate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength) + "...";
    }

    /**
     * Check for valid FQDN
     * 
     * @param host The hostname to check
     * @return false or true
     */
    public static boolean checkFQDN(String host) {
        // the language of (([a-zA-Z0-9\\-])+\\.)+([a-zA-Z]+), checked without a regex: a repeated group
        // recurses once per label and overflows the stack on a long name
        int lastDot = host.lastIndexOf('.');
        if (lastDot < 0 || lastDot == host.length() - 1) {
            return false;
        }
        for (int i = lastDot + 1; i < host.length(); i++) {
            if (!isAsciiLetter(host.charAt(i))) {
                return false;
            }
        }
        int labelLength = 0;
        for (int i = 0; i <= lastDot; i++) {
            char c = host.charAt(i);
            if (c == '.') {
                if (labelLength == 0) {
                    return false;
                }
                labelLength = 0;
            } else if (isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '-') {
                labelLength++;
            } else {
                return false;
            }
        }
        return true;
    }

    /**
     * @param name a domain name in its text form (RFC 1035 5.1)
     * @param index the index of a character of it, maybe escaped: "\\X" or "\\DDD"
     * @return the index of the next one
     */
    public static int nextNameCharacter(CharSequence name, int index) {
        if (name.charAt(index) != '\\') {
            return index + 1;
        }
        boolean isDecimal = index + 3 < name.length() && isDigit(name.charAt(index + 1))
            && isDigit(name.charAt(index + 2)) && isDigit(name.charAt(index + 3));
        return isDecimal ? index + 4 : Math.min(index + 2, name.length());
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }
}
