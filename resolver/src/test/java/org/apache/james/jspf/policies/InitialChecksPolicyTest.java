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

package org.apache.james.jspf.policies;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import org.apache.james.jspf.core.SPF1Record;
import org.apache.james.jspf.core.SPF1Utils;
import org.apache.james.jspf.core.SPFSession;
import org.apache.james.jspf.core.exceptions.NoneException;
import org.junit.Test;

public class InitialChecksPolicyTest {

    private static final String LABEL = "a".repeat(63);

    private final InitialChecksPolicy policy = new InitialChecksPolicy();

    private void assertNone(SPFSession session) throws Exception {
        try {
            policy.checkSPF(session);
            fail("expected a NoneException for " + session.getSenderDomain() + ", " + session.getCurrentDomain());
        } catch (NoneException e) {
            // expected
        }
    }

    private static SPFSession sessionOf(String senderDomain) {
        return new SPFSession("user@" + senderDomain, "helo.example.com", "192.0.2.1");
    }

    @Test
    public void shouldRejectAMalformedSenderDomain() throws Exception {
        for (String domain : new String[] {"example", "exam ple.com", "escape\\d.com", "a..example.com",
                LABEL + "a.example.com"}) {
            assertNone(sessionOf(domain));
        }
    }

    @Test
    public void shouldAcceptAWellFormedSenderDomain() throws Exception {
        for (String domain : new String[] {"example.com", "example.com.", "_a.example-1.com", LABEL + ".example.com"}) {
            assertEquals(null, policy.checkSPF(sessionOf(domain)));
        }
    }

    @Test
    public void shouldCheckTheLabelsOfEachRecordDomain() throws Exception {
        SPFSession session = sessionOf("example.com");
        policy.checkSPF(session);

        session.setCurrentDomain(LABEL + ".example.net");
        policy.checkSPF(session);
        // an escaped character counts for one, and an escaped dot separates no labels
        session.setCurrentDomain("\\\\\\032\\." + LABEL.substring(3) + ".example.net");
        policy.checkSPF(session);
        session.setCurrentDomain("a\\." + LABEL.substring(1) + ".example.net");
        assertNone(session);
        session.setCurrentDomain("spf." + LABEL + "a");
        assertNone(session);
    }

    @Test
    public void shouldCheckTheSenderDomainOfTheFirstRecordLookedUp() throws Exception {
        SPFSession session = sessionOf("example");
        // a local policy gave the record: only the characters of the sender domain are checked
        session.setAttribute(SPF1Utils.ATTRIBUTE_SPF1_RECORD, new SPF1Record("v=spf1 -all"));
        policy.checkSPF(session);

        session.removeAttribute(SPF1Utils.ATTRIBUTE_SPF1_RECORD);
        assertNone(session);
    }
}
