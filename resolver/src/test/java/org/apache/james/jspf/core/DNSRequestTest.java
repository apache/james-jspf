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

import static org.junit.Assert.assertEquals;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.apache.james.jspf.core.exceptions.NoneException;
import org.junit.Test;
import org.xbill.DNS.Name;
import org.xbill.DNS.TextParseException;

public class DNSRequestTest {

    private static String repeat(String s, int times) {
        return String.join("", Collections.nCopies(times, s));
    }

    private static boolean isDomainName(String name) {
        try {
            Name.fromString(name);
            return true;
        } catch (TextParseException e) {
            return false;
        }
    }

    private static boolean isAccepted(String name) {
        try {
            new DNSRequest(name, DNSRequest.A);
            return true;
        } catch (NoneException e) {
            return false;
        }
    }

    @Test
    public void shouldAcceptTheNamesDnsjavaParses() {
        String label = repeat("a", 63);
        List<String> names = Arrays.asList("example.com", "example.com.", "_spf.example.com", "a", "", ".", "..",
            ".example.com", "example..com", "example.com..", "a b.example.com", "a\\.b.example.com", "a\\",
            "a\\300.example.com", "\u00e9.example.com", "\u4e2d.example.com",
            label + ".com", label + "a.com",
            label + "." + label + "." + label + "." + repeat("a", 61),
            label + "." + label + "." + label + "." + repeat("a", 61) + ".",
            label + "." + label + "." + label + "." + repeat("a", 62),
            label + "." + label + "." + label + "." + repeat("a", 63),
            repeat("a.", 126) + "a", repeat("a.", 127), repeat("a.", 127) + "a", repeat("a.", 200));

        for (String name : names) {
            assertEquals(name, isDomainName(name), isAccepted(name));
        }
    }
}
