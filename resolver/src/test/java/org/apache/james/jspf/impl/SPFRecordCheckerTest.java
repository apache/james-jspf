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

package org.apache.james.jspf.impl;

import static org.junit.Assert.assertEquals;

import java.util.LinkedList;

import org.apache.james.jspf.core.SPFChecker;
import org.apache.james.jspf.core.exceptions.SPFErrorConstants;
import org.apache.james.jspf.executor.SPFResult;
import org.apache.james.jspf.helpers.FakeResolver;
import org.junit.Test;

public class SPFRecordCheckerTest {

    @Test
    public void policiesGivingNoRecordShouldReturnNone() throws Exception {
        SPF spf = new SPF(new DNSServiceXBillImpl(new FakeResolver())) {
            @Override
            public LinkedList<SPFChecker> getPolicies() {
                // no retriever and no NoSPFRecordFoundPolicy: the record is never set
                return new LinkedList<>();
            }
        };

        SPFResult result = spf.checkSPF("192.0.2.1", "user@example.com", "example.com");

        assertEquals(SPFErrorConstants.NONE_CONV, result.getResult());
    }

    @Test
    public void getPoliciesShouldFollowTheConfiguration() throws Exception {
        SPF spf = new SPF(new DNSServiceXBillImpl(new FakeResolver()));
        int defaultSize = spf.getPolicies().size();

        spf.setUseBestGuess(true);
        assertEquals(defaultSize + 1, spf.getPolicies().size());
        spf.setUseTrustedForwarder(true);
        assertEquals(defaultSize + 2, spf.getPolicies().size());
        spf.getFallbackPolicy();
        assertEquals(defaultSize + 3, spf.getPolicies().size());
        spf.getOverridePolicy();
        assertEquals(defaultSize + 4, spf.getPolicies().size());
        spf.setUseBestGuess(false);
        spf.setUseTrustedForwarder(false);
        assertEquals(defaultSize + 2, spf.getPolicies().size());
    }

    @Test
    public void changingTheReturnedPoliciesShouldNotChangeTheNextOnes() throws Exception {
        SPF spf = new SPF(new DNSServiceXBillImpl(new FakeResolver()));
        LinkedList<SPFChecker> policies = spf.getPolicies();
        LinkedList<SPFChecker> expected = new LinkedList<>(policies);

        policies.clear();

        assertEquals(expected, spf.getPolicies());
    }
}
