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

import org.apache.james.jspf.core.IPAddr;
import org.apache.james.jspf.core.exceptions.PermErrorException;

import junit.framework.TestCase;

public class IPAddrTest extends TestCase {

    public void testValidIp4Address() throws PermErrorException {
        assertEquals("in-addr", IPAddr.getInAddress("123.212.255.213"));
        assertEquals("in-addr", IPAddr.getInAddress("0.0.0.0"));
        assertEquals("in-addr", IPAddr.getInAddress("255.255.255.255"));
    }

    public void testValidIp4OverIpv6Address() throws PermErrorException {
        assertEquals("ip6", IPAddr.getInAddress("0:0:0:0:0:0:13.1.68.3"));
        assertEquals("ip6", IPAddr
                .getInAddress("0:0:0:0:0:FFFF:129.144.52.38"));
        assertEquals("ip6", IPAddr.getInAddress("::13.1.68.3"));
        assertEquals("ip6", IPAddr.getInAddress("::FFFF:129.144.52.38"));
    }

    public void testValidIp6Address() throws PermErrorException {
        assertEquals("ip6", IPAddr
                .getInAddress("FEDC:BA98:7654:3210:FEDC:BA98:7654:3210"));
        assertEquals("ip6", IPAddr.getInAddress("1080:0:0:0:8:800:200C:417A"));
        assertEquals("ip6", IPAddr.getInAddress("FF01:0:0:0:0:0:0:101"));
        assertEquals("ip6", IPAddr.getInAddress("0:0:0:0:0:0:0:1"));
        assertEquals("ip6", IPAddr.getInAddress("0:0:0:0:0:0:0:0"));
        assertEquals("ip6", IPAddr.getInAddress("1080::8:800:200C:417A"));
        assertEquals("ip6", IPAddr.getInAddress("FF01::101"));
        assertEquals("ip6", IPAddr.getInAddress("::1"));
        assertEquals("ip6", IPAddr.getInAddress("::"));
    }

    public void testIsValidIP6AddressCountsTheGroups() {
        assertTrue(Inet6Util.isValidIP6Address("1:2:3:4:5:6:7::"));
        assertTrue(Inet6Util.isValidIP6Address("::2:3:4:5:6:7:8"));
        assertTrue(Inet6Util.isValidIP6Address("1:2:3:4:5::7:8"));
        assertTrue(Inet6Util.isValidIP6Address("1:2:3:4:5:6:1.2.3.4"));
        assertTrue(Inet6Util.isValidIP6Address("1:2:3:4:5::1.2.3.4"));
        assertTrue(Inet6Util.isValidIP6Address("::1.2.3.4"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3:4:5:6:7:8:9"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3:4::5:6:7:8"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3::5:6:7:81.2.3.4"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3:4:5:6:7:1.2.3.4"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3:4:5:6:7"));
    }

    public void testIsIPAddrRejectsWhatIsNoAddress() {
        assertFalse(IPAddr.isIPAddr(""));
        assertFalse(IPAddr.isIPAddr("["));
        assertFalse(IPAddr.isIPAddr("2"));
        assertFalse(IPAddr.isIPAddr("1:2:3:4:5:6:7:8:9"));
        assertFalse(IPAddr.isIPAddr("1.2.3.4.5"));
        // RFC 791, RFC 4291 2.2: no trailing dot, as in a domain name
        assertFalse(IPAddr.isIPAddr("192.0.2.1."));
        assertFalse(IPAddr.isIPAddr("::."));
        assertTrue(IPAddr.isIPAddr("192.0.2.1"));
        assertTrue(IPAddr.isIPAddr("2001:db8::1"));
    }

    public void testInvalidIp6Address() throws PermErrorException {
        try {
            assertEquals("ip6", IPAddr.getInAddress("12AB:0:0:CD3"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr
                    .getInAddress("1080:0:0:0:8::800:200C:417A"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress("FF01:0:0:0:0:0:0:00000"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress("0:0:0:0:0:0:0:0:1"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress("0:0:0:0:0:0:0:O"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress("1080::8:800::200C:417A"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress("FF01:::101"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress(":1:"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("ip6", IPAddr.getInAddress(":"));
            fail();
        } catch (PermErrorException e) {
        }
    }

    public void testInvalidIp4AddressGreatThan255() {
        try {
            assertEquals("in-addr", IPAddr.getInAddress("333.212.255.213"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("in-addr", IPAddr.getInAddress("1.2.3."));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("in-addr", IPAddr.getInAddress("1.2.3.a"));
            fail();
        } catch (PermErrorException e) {
        }
        try {
            assertEquals("in-addr", IPAddr.getInAddress("1.1.1.1111"));
            fail();
        } catch (PermErrorException e) {
        }
    }

    public void testEmptyWordsAreInvalid() {
        assertFalse(Inet6Util.isValidIPV4Address(""));
        assertFalse(Inet6Util.isValidIPV4Address("1..2.3"));
        assertFalse(Inet6Util.isValidIPV4Address("1.2.3."));
        assertFalse(Inet6Util.isValidIPV4Address(".1.2.3"));
        assertFalse(Inet6Util.isValidIP6Address("1:2:3:4:5:6:7:"));
        assertTrue(Inet6Util.isValidIPV4Address("1.2.3.4"));
    }

    public void testIPV4AddressIsParsedInOnePass() {
        assertTrue(java.util.Arrays.equals(new byte[] {1, 2, (byte) 254, (byte) 255},
            Inet6Util.parseIPV4Address("1.2.254.255")));
        assertNull(Inet6Util.parseIPV4Address("1.2.3.256"));
        assertNull(Inet6Util.parseIPV4Address("1.2.3.4.5"));
        assertNull(Inet6Util.parseIPV4Address("1.2.3"));
        assertNull(Inet6Util.parseIPV4Address("1.2.3.0001"));
        assertNull(Inet6Util.parseIPV4Address("1.2.3.a"));
        assertNull(Inet6Util.parseIPV4Address("::1"));
    }

    public void testIPv4AndIPv6AddressesAreConverted() throws PermErrorException {
        assertEquals("192.0.2.3", IPAddr.getAddress("192.0.2.3").getIPAddress());
        assertEquals("2001:0DB8:0000:0000:0000:0000:0000:CB01", IPAddr.getAddress("2001:db8::cb01").getIPAddress());
        assertEquals("192.0.2.3", IPAddr.getAddress("::ffff:192.0.2.3").getIPAddress());
    }

    public void testInvalidAddressesAreRejected() {
        String[] invalid = {null, "", "[", "1.2.3", "1.2.3.256", "1:2:3:4:5:6:7:8:9", "2", "a.b.c.d"};
        for (String address : invalid) {
            try {
                IPAddr.getAddress(address);
                fail(address + " is not an address");
            } catch (PermErrorException e) {
                // expected
            }
        }
    }

    private static String randomAddress(java.util.Random random) {
        switch (random.nextInt(3)) {
            case 0:
                // few values, so that the addresses often share a prefix
                return random.nextInt(3) + "." + random.nextInt(3) + "." + (random.nextInt(2) * 255) + "." + random.nextInt(256);
            case 1:
                return "2001:db8:" + Integer.toHexString(random.nextInt(3)) + "::" + Integer.toHexString(random.nextInt(65536));
            default:
                return "::ffff:" + random.nextInt(2) + ".2.3." + random.nextInt(256);
        }
    }

    public void testMatchesMaskedIsTheComparisonOfTheMaskedAddresses() throws PermErrorException {
        java.util.Random random = new java.util.Random(42);
        int matches = 0;
        for (int n = 0; n < 50000; n++) {
            int maskLength = random.nextInt(130);
            IPAddr first = random.nextBoolean() ? IPAddr.getAddress(randomAddress(random), maskLength)
                : IPAddr.getIP6Address(randomAddress(random), maskLength);
            IPAddr second = IPAddr.getAddress(randomAddress(random), maskLength);

            boolean expected = first.getMaskedIPAddress().equals(second.getMaskedIPAddress());
            assertEquals(first + " " + second + "/" + maskLength, expected, first.matchesMasked(second));
            if (expected) {
                matches++;
            }
        }
        assertTrue(matches > 1000);
    }

    public void testMatchesMaskedGivesTheSameResultForAString() throws PermErrorException {
        String[] addresses = {"192.0.2.1", "192.0.2.129", "192.0.3.1", "0.0.0.0", "255.255.255.255", "127.128.0.1",
            "::ffff:192.0.2.1", "::ffff:c000:201", "2001:db8::1", "2001:db8::8000", "::"};
        int[] masks = {0, 1, 8, 9, 23, 24, 25, 31, 32, 64, 113, 128};
        for (String address : addresses) {
            for (int mask : masks) {
                IPAddr network = IPAddr.getAddress(address, mask);
                for (String other : addresses) {
                    assertEquals(address + "/" + mask + " " + other,
                        network.matchesMasked(IPAddr.getAddress(other)), network.matchesMasked(other));
                }
            }
        }
    }

    public void testMatchesMaskedRejectsAnInvalidAddress() throws PermErrorException {
        IPAddr network = IPAddr.getAddress("192.0.2.1", 24);
        for (String invalid : new String[] {"", "192.0.2", "192.0.2.256", "192.0.2.1.1", "192.0.2.a", "192..2.1", null}) {
            try {
                network.matchesMasked(invalid);
                fail("expected a PermErrorException for " + invalid);
            } catch (PermErrorException e) {
                // expected
            }
        }
    }

    public void testHexadecimalForms() throws PermErrorException {
        IPAddr address = IPAddr.getAddress("2001:db8:0:1::ab:ff00");
        assertEquals("2001:0DB8:0000:0001:0000:0000:00AB:FF00", address.getIPAddress());
        assertEquals("2.0.0.1.0.D.B.8.0.0.0.0.0.0.0.1.0.0.0.0.0.0.0.0.0.0.A.B.F.F.0.0", address.getNibbleFormat());
        assertEquals("0.0.F.F.B.A.0.0.0.0.0.0.0.0.0.0.1.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.ip6.arpa", address.getReverseIP());
        assertEquals("200.2.0.192.in-addr.arpa", IPAddr.getAddress("192.0.2.200").getReverseIP());
    }
}
