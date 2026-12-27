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

package org.apache.james.jspf.parser;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.apache.james.jspf.core.exceptions.PermErrorException;
import org.apache.james.jspf.impl.DefaultTermsFactory;
import org.junit.Test;

public class RFC4408SPF1ParserMessageTest {

    private final RFC4408SPF1Parser parser = new RFC4408SPF1Parser(new DefaultTermsFactory());

    @Test
    public void anInvalidTermShouldBeQuotedInAShortMessage() throws Exception {
        String[] terms = {"z".repeat(60000), "!!", "ip4:" + "1".repeat(60000), "ip4:1.2.3.4/" + "1".repeat(60000),
            "redirect=a.com redirect=" + "a.".repeat(30000) + "com"};
        for (String term : terms) {
            try {
                parser.parse("v=spf1 " + term);
                fail("expected a PermErrorException");
            } catch (PermErrorException e) {
                assertTrue(e.getMessage(), e.getMessage().length() < 300);
            }
        }
    }
}
