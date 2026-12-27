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

import junit.framework.TestCase;

/**
 * RFC4408 8.2. Expansion Examples
 */
public class MacroExpandTest extends TestCase {

    private final class rfcIP6MacroData extends rfcIP4MacroData {
        public String getInAddress() {
            return "ip6";
        }

        public String getMacroIpAddress() {
            return "2.0.0.1.0.D.B.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.C.B.0.1";
        }

        public String getReadableIP() {
            return "2001:DB8::CB01";
        }
    }

    private class rfcIP4MacroData implements MacroData {
        public String getCurrentSenderPart() {
            return "strong-bad";
        }

        public String getMailFrom() {
            return "strong-bad@email.example.com";
        }

        public String getHostName() {
            return "email.example.com";
        }

        public String getCurrentDomain() {
            return "email.example.com";
        }

        public String getInAddress() {
            return "in-addr";
        }

        public String getClientDomain() {
            return "clientdomain";
        }

        public String getSenderDomain() {
            return "email.example.com";
        }

        public String getMacroIpAddress() {
            return "192.0.2.3";
        }

        public long getTimeStamp() {
            return System.currentTimeMillis();
        }

        public String getReadableIP() {
            return "192.0.2.3";
        }

        public String getReceivingDomain() {
            return "receivingdomain";
        }
    }

    MacroExpand defIp4me = null;

    MacroExpand defIp6me = null;

    protected void setUp() throws Exception {
        super.setUp();
        defIp4me = new MacroExpand(null);
        defIp6me = new MacroExpand(null);
    }

    public void testPercS() throws PermErrorException {
        assertEquals("strong-bad@email.example.com", defIp4me
                .expand("%{s}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testPercK() throws PermErrorException {
        try {
            defIp4me.expand("%{k}", new rfcIP4MacroData(), MacroExpand.DOMAIN);
            fail("%{k} is not a valid expansion");
        } catch (PermErrorException e) {
        }
    }

    public void testPercentAloneIsError() throws PermErrorException {
        try {
            defIp4me.expand("%{s}%", new rfcIP4MacroData(), MacroExpand.DOMAIN);
            fail("invalid percent at end of line");
        } catch (PermErrorException e) {
        }
    }

    public void testDoublePercent() throws PermErrorException {
        assertEquals("%", defIp4me.expand("%%", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testPercO() throws PermErrorException {
        assertEquals("email.example.com", defIp4me.expand("%{o}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testPercD() throws PermErrorException {
        assertEquals("email.example.com", defIp4me.expand("%{d}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("email.example.com", defIp4me.expand("%{d4}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("email.example.com", defIp4me.expand("%{d3}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("example.com", defIp4me.expand("%{d2}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("com", defIp4me.expand("%{d1}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("com.example.email", defIp4me.expand("%{dr}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("example.email", defIp4me.expand("%{d2r}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testDigitTransformerAboveAnIntKeepsAllTheParts() throws PermErrorException {
        assertEquals("email.example.com", defIp4me.expand("%{d99999999999}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("com.example.email", defIp4me.expand("%{d99999999999r}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testLongZeroDigitTransformerIsError() {
        try {
            defIp4me.expand("%{d00000000000}", new rfcIP4MacroData(), MacroExpand.DOMAIN);
            fail("zero digit transformer");
        } catch (PermErrorException e) {
        }
    }

    public void testPercL() throws PermErrorException {
        assertEquals("strong-bad", defIp4me.expand("%{l}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("strong.bad", defIp4me.expand("%{l-}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("strong-bad", defIp4me.expand("%{lr}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("bad.strong", defIp4me.expand("%{lr-}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
        assertEquals("strong", defIp4me.expand("%{l1r-}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testLongDomainSpecIsTruncatedWithoutOverflowingTheStack() throws PermErrorException {
        // expanded past MAX_EXPANDED_DOMAIN_LENGTH
        String domain = defIp4me.expand("%{d}.".repeat(5000) + "com", new rfcIP4MacroData(), MacroExpand.DOMAIN);

        assertEquals(truncated("email.example.com.".repeat(5000) + "com"), domain);
    }

    // RFC 7208 7.3, on the whole expansion
    private static String truncated(String domain) {
        if (domain.length() <= 253) {
            return domain;
        }
        int split = domain.indexOf('.', domain.length() - 254);
        return domain.substring((split < 0 ? domain.lastIndexOf('.') : split) + 1);
    }

    public void testLongDomainIsCutAfterTheFirstDotThatLeavesAtMost253Characters() throws PermErrorException {
        String domain = defIp4me.expand("a.".repeat(200) + "com", new rfcIP4MacroData(), MacroExpand.DOMAIN);

        // RFC 7208 7.3
        assertEquals("a.".repeat(125) + "com", domain);
    }

    public void testLongLastLabelOfALongDomainIsKeptWhole() throws PermErrorException {
        String domain = defIp4me.expand("%{d}." + "a".repeat(300), new rfcIP4MacroData(), MacroExpand.DOMAIN);

        assertEquals("a".repeat(300), domain);
    }

    public void testLongLiteralDomainSpecIsTruncatedWithoutOverflowingTheStack() throws PermErrorException {
        String domain = defIp4me.expand("a.".repeat(5000) + "com", new rfcIP4MacroData(), MacroExpand.DOMAIN);

        assertTrue(domain.length() <= 253);
        assertTrue(domain.endsWith(".a.com"));
    }

    public void testExample1() throws PermErrorException {
        assertEquals("3.2.0.192.in-addr._spf.example.com", defIp4me
                .expand("%{ir}.%{v}._spf.%{d2}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testExample2() throws PermErrorException {
        assertEquals("bad.strong.lp._spf.example.com", defIp4me
                .expand("%{lr-}.lp._spf.%{d2}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testExample3() throws PermErrorException {
        assertEquals("bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
                defIp4me.expand("%{lr-}.lp.%{ir}.%{v}._spf.%{d2}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testExample4() throws PermErrorException {
        assertEquals("3.2.0.192.in-addr.strong.lp._spf.example.com", defIp4me
                .expand("%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testExample5() throws PermErrorException {
        assertEquals("example.com.trusted-domains.example.net", defIp4me
                .expand("%{d2}.trusted-domains.example.net", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testExample6_ipv6() throws PermErrorException {
        assertEquals(
                "1.0.B.C.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.ip6._spf.example.com",
                defIp6me.expand("%{ir}.%{v}._spf.%{d2}", new rfcIP6MacroData(), MacroExpand.EXPLANATION));
    }
    
    public void testLocalPartWithSpecialChars() throws PermErrorException {

        assertEquals(
                "+exists:CL.192.0.2.3.FR.test{$LNAME}@email.example.com.spf.test.com",
                defIp4me.expand("+exists:CL.%{i}.FR.%{s}.spf.test.com",
                        new rfcIP4MacroData() {
                            public String getMailFrom() {
                                return "test{$LNAME}@email.example.com";
                            }

                            public String getCurrentSenderPart() {
                                return "test{$LNAME}";
                            }
                        }, MacroExpand.DOMAIN));

        // a \ of the local part is escaped, as the expansion is a domain name in its text form
        assertEquals(
                "+exists:CL.192.0.2.3.FR.tes\\\\t{$LNAME}@email.example.com.spf.test.com",
                defIp4me.expand("+exists:CL.%{i}.FR.%{s}.spf.test.com",
                        new rfcIP4MacroData() {
                            public String getMailFrom() {
                                return "tes\\t{$LNAME}@email.example.com";
                            }

                            public String getCurrentSenderPart() {
                                return "tes\\t{$LNAME}";
                            }
                        }, MacroExpand.DOMAIN));
    }

    private static String parts(String value, String delimiters, boolean reversed, int keptParts) {
        StringBuilder out = new StringBuilder("x.");
        if (reversed) {
            MacroExpand.appendReversedParts(out, value, delimiters, keptParts);
        } else {
            MacroExpand.appendParts(out, value, delimiters, keptParts);
        }
        return out.substring(2);
    }

    public void testPartsKeepTheEmptyOnes() {
        assertEquals("a..b.", parts(".a..b.", ".", false, Integer.MAX_VALUE));
        assertEquals("b..a.", parts(".a..b.", ".", true, Integer.MAX_VALUE));
        assertEquals("", parts("", ".", false, Integer.MAX_VALUE));
        assertEquals("", parts("", ".", true, 1));
    }

    public void testPartsAreSplitOnEachDelimiter() {
        assertEquals("a.b.c.d", parts("a-b+c.d", ".-+", false, Integer.MAX_VALUE));
        assertEquals("d.c.b.a", parts("a-b+c.d", ".-+", true, 4));
        assertEquals("c.d", parts("a-b+c.d", ".-+", false, 2));
        assertEquals("b.a", parts("a-b+c.d", ".-+", true, 2));
    }

    /**
     * The former algorithm: a list of parts, reversed, then joined
     */
    private static String referenceParts(String value, String delimiters, boolean reversed, int keptParts) {
        java.util.List<String> parts = new java.util.ArrayList<>();
        int start = 0;
        for (int i = 0; i < value.length(); i++) {
            if (delimiters.indexOf(value.charAt(i)) >= 0) {
                parts.add(value.substring(start, i));
                start = i + 1;
            }
        }
        parts.add(value.substring(start));
        if (reversed) {
            java.util.Collections.reverse(parts);
        }
        StringBuilder joined = new StringBuilder();
        for (String part : parts.subList(Math.max(0, parts.size() - keptParts), parts.size())) {
            if (joined.length() > 0) {
                joined.append('.');
            }
            joined.append(part);
        }
        return joined.toString();
    }

    public void testPartsAreThoseOfTheReference() {
        java.util.Random random = new java.util.Random(7);
        int[] kept = {1, 2, 3, 5, Integer.MAX_VALUE};
        for (int i = 0; i < 100000; i++) {
            StringBuilder value = new StringBuilder();
            for (int j = random.nextInt(10); j > 0; j--) {
                value.append("ab.-+".charAt(random.nextInt(5)));
            }
            String delimiters = random.nextBoolean() ? "." : "-+";
            boolean reversed = random.nextBoolean();
            int keptParts = kept[random.nextInt(kept.length)];
            assertEquals(value + " " + delimiters + " " + reversed + " " + keptParts,
                referenceParts(value.toString(), delimiters, reversed, keptParts),
                parts(value.toString(), delimiters, reversed, keptParts));
        }
    }

    public void testEmptyPartsAreKeptInTheExpansion() throws PermErrorException {
        assertEquals("bad..strong", defIp4me.expand("%{lr-}", new rfcIP4MacroData() {
            public String getCurrentSenderPart() {
                return "strong--bad";
            }
        }, MacroExpand.DOMAIN));
    }
    public void testADomainUnderTheLimitIsExpandedThenTruncated() throws PermErrorException {
        String domain = defIp4me.expand("%{d}.".repeat(400) + "example.net", new rfcIP4MacroData(), MacroExpand.DOMAIN);

        // RFC 7208 7.3: the left-most labels are removed down to 253 characters
        assertTrue(domain.length() <= 253);
        assertTrue(domain.endsWith(".email.example.com.example.net"));
    }

    public void testADomainExpandedPastTheLimitIsTruncated() throws PermErrorException {
        // each macro grows into a HELO of 643 characters
        String longHelo = ("a".repeat(63) + ".").repeat(10) + "com";
        String reversedHelo = "com." + ("a".repeat(63) + ".").repeat(9) + "a".repeat(63);
        String[][] inputsAndExpansions = {
            {"%{h}".repeat(700), longHelo.repeat(700)},
            {"%{h}.".repeat(700) + "example.net", (longHelo + ".").repeat(700) + "example.net"},
            {"%{hr}.".repeat(700) + "example.net", (reversedHelo + ".").repeat(700) + "example.net"}};
        for (String[] inputAndExpansion : inputsAndExpansions) {
            String domain = defIp4me.expand(inputAndExpansion[0], new rfcIP4MacroData() {
                public String getHostName() {
                    return longHelo;
                }
            }, MacroExpand.DOMAIN);

            assertEquals(truncated(inputAndExpansion[1]), domain);
        }
    }

    public void testADomainWhoseMacrosExpandPastTheWorkLimitIsAPermError() {
        String longHelo = ("a".repeat(63) + ".").repeat(10) + "com";
        try {
            defIp4me.expand("%{h}.".repeat(MacroExpand.MAX_DOMAIN_EXPANSION_WORK / longHelo.length() + 1) + "com",
                new rfcIP4MacroData() {
                    public String getHostName() {
                        return longHelo;
                    }
                }, MacroExpand.DOMAIN);
            fail("domain macros expanded past " + MacroExpand.MAX_DOMAIN_EXPANSION_WORK + " characters should be a permerror");
        } catch (PermErrorException e) {
        }
    }

    public void testMacrosThatKeepAFewLabelsOfALongValueCountTheWholeValue() {
        String longHelo = ("a".repeat(63) + ".").repeat(120) + "com";
        try {
            defIp4me.expand("%{h1}".repeat(13000), new rfcIP4MacroData() {
                public String getHostName() {
                    return longHelo;
                }
            }, MacroExpand.DOMAIN);
            fail("macros handling more than " + MacroExpand.MAX_DOMAIN_EXPANSION_WORK + " characters should be a permerror");
        } catch (PermErrorException e) {
        }
    }

    public void testManyShortMacrosAreTruncated() throws PermErrorException {
        // each macro grows by "com", past twice MAX_EXPANDED_DOMAIN_LENGTH
        String domain = defIp4me.expand("%{h1}.".repeat(13000) + "example.net", new rfcIP4MacroData(), MacroExpand.DOMAIN);

        assertEquals(truncated("com.".repeat(13000) + "example.net"), domain);
    }

    public void testALongLocalPartIsTruncatedWithTheDomain() throws PermErrorException {
        String localPart = "a".repeat(8170);
        String domain = defIp4me.expand("%{ir}.%{l1r+-}._spf.%{d}", new rfcIP4MacroData() {
            public String getCurrentSenderPart() {
                return localPart;
            }
        }, MacroExpand.DOMAIN);

        assertEquals("_spf.email.example.com", domain);
    }

    public void testACRInTheDroppedPartOfADomainIsAPermError() {
        try {
            defIp4me.expand("%{l}." + "%{d}.".repeat(1000) + "com", new rfcIP4MacroData() {
                public String getCurrentSenderPart() {
                    return "a\rb";
                }
            }, MacroExpand.DOMAIN);
            fail("a CR in a macro-expanded domain should be a permerror");
        } catch (PermErrorException e) {
        }
    }

    public void testAnExplanationUnderTheLimitIsExpanded() throws PermErrorException {
        String explanation = defIp4me.expand("%{d} ".repeat(50), new rfcIP4MacroData(), MacroExpand.EXPLANATION);

        assertEquals("email.example.com ".repeat(50).trim(), explanation);
    }

    public void testAnExplanationExpandedPastTheLimitIsAPermError() {
        // a few KB of macros, each growing into the whole sender domain
        String[] inputs = {"%{d}".repeat(2000), "%{d} ".repeat(2000), "a".repeat(MacroExpand.MAX_EXPLANATION_LENGTH + 1)};
        for (String input : inputs) {
            try {
                defIp4me.expand(input, new rfcIP4MacroData(), MacroExpand.EXPLANATION);
                fail("an explanation longer than " + MacroExpand.MAX_EXPLANATION_LENGTH + " characters should be a permerror");
            } catch (PermErrorException e) {
            }
        }
    }

    public void testPlainTargetIsReturnedAsIs() throws PermErrorException {
        assertEquals("_spf.mail.example.net", defIp4me.expand("_spf.mail.example.net", new rfcIP4MacroData(), MacroExpand.DOMAIN));
    }

    public void testInvalidMacroExpandsAreErrors() {
        String[] invalid = {"a%", "%{", "%{d", "%{dR}", "%{x}", "%{}", "%a", "a\tb%{d}", "\u00e9%{d}", "%{d1.2}"};
        for (String input : invalid) {
            try {
                defIp4me.expand(input, new rfcIP4MacroData(), MacroExpand.EXPLANATION);
                fail(input + " should be a permerror");
            } catch (PermErrorException e) {
                // expected
            }
        }
    }

    public void testMacroValueWithReplacementCharactersIsCopied() throws PermErrorException {
        assertEquals("a$1\\b.x", defIp4me.expand("%{l}.x", new rfcIP4MacroData() {
            public String getCurrentSenderPart() {
                return "a$1\\b";
            }
        }, MacroExpand.EXPLANATION));
    }

    /**
     * The former tokenizer: a regex find per macro-expand or macro-literal, each cell expanded alone.
     */
    private String referenceExpansion(String input, MacroData data) throws PermErrorException {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(SPFTermsRegexps.MACRO_STRING_REGEX_TOKEN).matcher(input);
        StringBuilder out = new StringBuilder();
        int pos = 0;
        while (matcher.find()) {
            if (pos != matcher.start()) {
                throw new PermErrorException("Middle part does not match");
            }
            String token = matcher.group();
            if (token.startsWith("%{")) {
                out.append(defIp4me.expand(token, data, MacroExpand.EXPLANATION));
            } else if ("%_".equals(token)) {
                out.append(' ');
            } else if ("%-".equals(token)) {
                out.append("%20");
            } else if ("%%".equals(token)) {
                out.append('%');
            } else {
                out.append(token);
            }
            pos = matcher.end();
        }
        if (pos != input.length()) {
            throw new PermErrorException("End part does not match");
        }
        return out.toString();
    }

    public void testExpansionIsTheOneOfTheFormerTokenizer() {
        String[] pieces = {"%", "{", "}", "%{", "%%", "%_", "%-", "d", "l", "i", "r", "c", "k", "R", "1", "2", "0",
            ".", "-", "+", "=", "/", ",", "_", "$", "\\", "a", "\u00e9", "\t", "~", "!"};
        java.util.Random random = new java.util.Random(42);
        for (int n = 0; n < 20000; n++) {
            StringBuilder input = new StringBuilder();
            int length = random.nextInt(8);
            for (int k = 0; k < length; k++) {
                input.append(pieces[random.nextInt(pieces.length)]);
            }
            String expected;
            try {
                expected = referenceExpansion(input.toString(), new rfcIP4MacroData());
            } catch (PermErrorException e) {
                expected = "permerror";
            }
            String actual;
            try {
                actual = defIp4me.expand(input.toString(), new rfcIP4MacroData(), MacroExpand.EXPLANATION);
            } catch (PermErrorException e) {
                actual = "permerror";
            }
            assertEquals(input.toString(), expected, actual);
        }
    }

    public void testIsDomainSpecReadsTheLanguageOfItsRegex() {
        java.util.regex.Pattern regex = java.util.regex.Pattern.compile(SPFTermsRegexps.DOMAIN_SPEC_REGEX);
        String[] tokens = {"a", "Z", "7", "-", ".", ".", "_", "%", "{", "}", "%{d}", "%{ir-.}", "%{l12r+}", "%{c}", "%{k}",
            "%%", "%_", "%-", ".com", ".com.", ".1", " ", "\t", "\u00e9", "\u0661", "/", "~", "\u007f", "\n"};
        java.util.Random random = new java.util.Random(20);
        int valid = 0;
        for (int i = 0; i < 200000; i++) {
            StringBuilder input = new StringBuilder();
            for (int j = random.nextInt(8); j > 0; j--) {
                input.append(tokens[random.nextInt(tokens.length)]);
            }
            boolean expected = regex.matcher(input).matches();
            assertEquals(input.toString(), expected, MacroExpand.isDomainSpec(input.toString()));
            valid += expected ? 1 : 0;
        }
        assertTrue(valid > 10000);
    }

    private static java.util.List<String> labels(String name) throws Exception {
        org.xbill.DNS.Name parsed = org.xbill.DNS.Name.fromString(name, org.xbill.DNS.Name.root);
        java.util.List<String> labels = new java.util.ArrayList<>();
        for (int i = 0; i < parsed.labels() - 1; i++) {
            byte[] label = parsed.getLabel(i);
            labels.add(new String(label, 1, label.length - 1, java.nio.charset.StandardCharsets.ISO_8859_1));
        }
        return labels;
    }

    private String expandWithLocalPart(String input, String localPart) throws PermErrorException {
        return defIp4me.expand(input, new rfcIP4MacroData() {
            public String getCurrentSenderPart() {
                return localPart;
            }
        }, MacroExpand.DOMAIN);
    }

    public void testABackslashStaysInItsLabel() throws Exception {
        assertEquals(java.util.Arrays.asList("x\\", "_spf", "example", "com"),
            labels(expandWithLocalPart("%{l1r+}._spf.example.com", "x\\+")));
        assertEquals(java.util.Arrays.asList("a\\", "b", "example", "com"),
            labels(expandWithLocalPart("%{l}.example.com", "a\\.b")));
        assertEquals(java.util.Arrays.asList("a\\046b", "example", "com"),
            labels(expandWithLocalPart("%{l}.example.com", "a\\046b")));
    }

    public void testTheCurrentDomainIsNotEscapedAgain() throws PermErrorException {
        String included = expandWithLocalPart("%{l}.example.com", "a\\b");
        assertEquals("a\\\\b.example.com", included);
        assertEquals("_spf.a\\\\b.example.com", defIp4me.expand("_spf.%{d}", new rfcIP4MacroData() {
            public String getCurrentDomain() {
                return included;
            }
        }, MacroExpand.DOMAIN));
    }

    public void testTheReceivingDomainIsUnknownUnlessGiven() throws PermErrorException {
        SPFSession session = new SPFSession("user@example.com", "helo.example.com", "192.0.2.1");
        assertEquals("checked by unknown", defIp4me.expand("checked by %{r}", session, MacroExpand.EXPLANATION));

        session.setReceivingDomain("mx.example.org");
        assertEquals("checked by mx.example.org", defIp4me.expand("checked by %{r}", session, MacroExpand.EXPLANATION));
    }

    private String expandWithClientDomain(String input, String clientDomain) throws PermErrorException {
        return defIp4me.expand(input, new rfcIP4MacroData() {
            public String getClientDomain() {
                return clientDomain;
            }
        }, MacroExpand.DOMAIN);
    }

    public void testThePtrNameIsNotEscapedAgain() throws Exception {
        assertEquals("my\\032host.example.com._allow.example.org",
            expandWithClientDomain("%{p}._allow.example.org", "my\\032host.example.com"));
        assertEquals(java.util.Arrays.asList("com", "example", "a.b", "org"),
            labels(expandWithClientDomain("%{pr}.org", "a\\.b.example.com")));
        assertEquals(java.util.Arrays.asList("com", "example", "a\\", "org"),
            labels(expandWithClientDomain("%{pr}.org", "a\\\\.example.com")));
        assertEquals(java.util.Arrays.asList("a.b", "example", "com"),
            labels(expandWithClientDomain("%{p3}", "x.a\\.b.example.com")));
    }

    public void testAnEscapedCharacterCountsForOneInTheTruncation() throws Exception {
        String label = "%{l}." + "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63);
        // 60 + 3 * 64 = 252 characters, 257 once the backslashes are escaped
        String localPart = "\\\\\\\\\\" + "x".repeat(55);
        assertEquals(localPart, labels(expandWithLocalPart(label, localPart)).get(0));
        // 254 characters: the left-most label is removed
        assertEquals("a".repeat(63), labels(expandWithLocalPart(label, localPart + "xx")).get(0));
        assertEquals(localPart + "x", labels(expandWithLocalPart(label + ".", localPart + "x")).get(0));
    }

    public void testALongValueIsNotCutInsideAnEscape() throws Exception {
        for (int length = 8190; length < 8200; length++) {
            assertEquals("example.com",
                expandWithLocalPart("%{l}.example.com", "\\".repeat(length)));
            assertEquals("example.com",
                expandWithLocalPart("%{l}.example.com", "x" + "\\".repeat(length)));
        }
    }
}
