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

import java.util.ArrayList;
import java.util.Arrays;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertNull;

public class SPFSessionTest {
    @Test
    public void testGetMacroIpAddress() {
        SPFSession d = new SPFSession("mailfrom@fromdomain.com","helodomain.com","2001:DB8::CB01");
        assertEquals("2.0.0.1.0.D.B.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.C.B.0.1",d.getMacroIpAddress());
    }

    @Test
    public void shouldReturnInvalidIP6() {
        String addr = "2001:db8::644:f:f:f:x";
        SPFSession spfSession = new SPFSession("", "", addr);
        assertEquals("invalid", spfSession.getInAddress());
    }

    @Test
    public void shouldReturnInvalidIP4() {
        String addr = "192.168.0.256";
        SPFSession spfSession = new SPFSession("", "", addr);
        assertEquals("invalid", spfSession.getInAddress());
    }

    @Test
    public void shouldReturnValidIP6() {
        String addr = "2001:db8::644:f:f:f:1";
        SPFSession spfSession = new SPFSession("", "", addr);
        assertEquals("ip6", spfSession.getInAddress());
    }

    @Test
    public void theSenderDomainShouldBeThatOfTheTrimmedMailFrom() {
        SPFSession spfSession = new SPFSession(" foo@example.com\t", "mail.example.org", "192.0.2.1");

        assertEquals("example.com", spfSession.getSenderDomain());
        assertEquals("foo", spfSession.getCurrentSenderPart());
        assertEquals("foo@example.com", spfSession.getMailFrom());
    }

    @Test
    public void aMailFromOfSpacesShouldBeTheNullSender() {
        SPFSession spfSession = new SPFSession("  ", "mail.example.org", "192.0.2.1");

        // RFC 7208 2.4: "postmaster@" and the HELO identity
        assertEquals("mail.example.org", spfSession.getSenderDomain());
        assertEquals("postmaster@mail.example.org", spfSession.getMailFrom());
    }

    @Test
    public void theClientAddressShouldBeTrimmedOfControlCharacters() {
        // as read from a line of a protocol
        SPFSession spfSession = new SPFSession("foo@example.com", "mail.example.org", "192.0.2.10\n");

        assertEquals("192.0.2.10", spfSession.getIpAddress());
        assertNull(spfSession.getCurrentResultExpanded());
    }

    @Test
    public void controlCharactersShouldStayInTheIdentities() {
        SPFSession spfSession = new SPFSession("foo@example.com\u0002", "mail.example.org\u0001", "192.0.2.1");

        // only spaces and tabs are trimmed: a control character makes a malformed domain, not another one
        assertEquals("example.com\u0002", spfSession.getSenderDomain());
        assertEquals("mail.example.org\u0001", spfSession.getHostName());
    }

    @Test
    public void shouldReturnIPv4Mapped() {
        SPFSession spfSession = new SPFSession("", "", "::ffff:192.168.1.1");
        assertEquals("in-addr", spfSession.getInAddress());
    }

    @Test
    public void shouldReturnIPv4OfAnAddressWithSpaces() {
        SPFSession spfSession = new SPFSession("", "", " 192.168.1.1 ");
        assertNull(spfSession.getCurrentResultExpanded());
        assertEquals("in-addr", spfSession.getInAddress());
    }

    @Test
    public void shouldReturnValidIP6OfAnAddressWithSpaces() {
        SPFSession spfSession = new SPFSession("", "", " 2001:db8::1 ");
        assertNull(spfSession.getCurrentResultExpanded());
        assertEquals("ip6", spfSession.getInAddress());
    }

    @Test
    public void everyFormOfAnIpv4MappedAddressShouldBeAnIpv4Client() {
        String[][] forms = {
            {"::ffff:10.0.0.1", "10.0.0.1"},
            {"::FFFF:192.0.2.200", "192.0.2.200"},
            {"0:0:0:0:0:ffff:1.2.3.4", "1.2.3.4"},
            {"::ffff:102:304", "1.2.3.4"},
            {"::ffff:c000:2c8", "192.0.2.200"}};

        for (String[] form : forms) {
            SPFSession spfSession = new SPFSession("", "", form[0]);

            assertEquals(form[0], form[1], spfSession.getIpAddress());
            assertEquals(form[0], form[1], spfSession.getMacroIpAddress());
        }
    }

    @Test
    public void anIpv6AddressOutOfTheIpv4MappedRangeShouldStayIpv6() {
        for (String address : new String[] {"2001:db8::1", "::1.2.3.4", "::fffe:1.2.3.4", "1::ffff:1.2.3.4"}) {
            SPFSession spfSession = new SPFSession("", "", address);

            assertEquals(address, spfSession.getIpAddress());
        }
    }

    @Test
    public void aZonedIpv6AddressShouldStayAsGiven() {
        for (String address : new String[] {"fe80::1%1", "2001:db8::1.2.3.4%1", "::ffff:102:304%1"}) {
            SPFSession spfSession = new SPFSession("", "", address);

            assertEquals(address, spfSession.getIpAddress());
        }
    }

    @Test
    public void shouldReturnIPv4() {
        SPFSession spfSession = new SPFSession("", "", "192.168.1.1");
        assertEquals("in-addr", spfSession.getInAddress());
    }

    @Test
    public void theClientDomainShouldFollowTheCurrentDomain() {
        SPFSession session = new SPFSession("user@example.com", "helo.example.com", "192.0.2.1");
        assertNull(session.getClientDomain());
        session.setValidatedClientNames(Arrays.asList("..", "first.example.org", "mail.example.net", "Example.NET", "a.example.com"));

        session.setCurrentDomain("example.net");
        assertEquals("Example.NET", session.getClientDomain());
        assertEquals("Example.NET", session.getClientDomain());
        session.setCurrentDomain("example.com");
        assertEquals("a.example.com", session.getClientDomain());
        session.setCurrentDomain("example.org.");
        assertEquals("first.example.org", session.getClientDomain());
        session.setCurrentDomain("other.example");
        assertEquals("..", session.getClientDomain());
    }

    @Test
    public void theClientDomainShouldBeUnknownWithoutValidatedName() {
        SPFSession session = new SPFSession("user@example.com", "helo.example.com", "192.0.2.1");
        session.setValidatedClientNames(new ArrayList<>());

        assertEquals("unknown", session.getClientDomain());
    }

    @Test
    public void theFamilyShouldBeThatOfTheAddressChecked() {
        assertFalse(new SPFSession("", "", "192.0.2.1").isIPv6());
        assertFalse(new SPFSession("", "", "::ffff:192.0.2.1").isIPv6());
        assertTrue(new SPFSession("", "", "2001:db8::1").isIPv6());
        assertTrue(new SPFSession("", "", "fe80::1%1").isIPv6());
    }

    @Test
    public void theMailFromShouldBeSplitOnItsLastAt() {
        // mailFrom, local part, domain
        String[][] cases = {
            {"user@example.com", "user", "example.com"},
            {"a@b@example.com", "a@b", "example.com"},
            {"@example.com", "postmaster", "example.com"},
            {"example.com", "postmaster", "example.com"},
            {"user@", "postmaster", "user@"},
            {"@", "postmaster", "@"},
            {"a@@example.com", "a@", "example.com"},
            {"a@b@", "a@", "b"}};
        for (String[] c : cases) {
            SPFSession session = new SPFSession(c[0], "helo.example.com", "192.0.2.1");
            assertEquals(c[0], c[1], session.getCurrentSenderPart());
            assertEquals(c[0], c[2], session.getSenderDomain());
        }
    }
}
