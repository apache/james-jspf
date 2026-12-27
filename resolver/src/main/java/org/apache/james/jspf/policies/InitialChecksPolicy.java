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

import org.apache.james.jspf.core.DNSLookupContinuation;
import org.apache.james.jspf.core.SPF1Record;
import org.apache.james.jspf.core.SPF1Utils;
import org.apache.james.jspf.core.SPFChecker;
import org.apache.james.jspf.core.SPFSession;
import org.apache.james.jspf.core.exceptions.NeutralException;
import org.apache.james.jspf.core.exceptions.NoneException;
import org.apache.james.jspf.core.exceptions.PermErrorException;
import org.apache.james.jspf.core.exceptions.TempErrorException;
import org.xbill.DNS.Name;
import org.xbill.DNS.TextParseException;

/**
 * Run the checks on the validity of the domain
 * This is an override filter to be executed as the first 
 * so it should be added as the last filter.
 */
public final class InitialChecksPolicy implements SPFChecker {
    /**
     * @param domain a domain of the SMTP session
     * @return true if it holds only the characters of a host name: letters, digits, "-" and ".",
     *         and "_", seen in names; an internationalized name is given as A-labels (RFC 7208 4.3)
     */
    private static boolean holdsOnlyHostNameCharacters(String domain) {
        for (int i = 0; i < domain.length(); i++) {
            char c = domain.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param domain a domain, in its text form: an escaped character counts for one
     * @return true if one of its labels is longer than 63 characters
     */
    private static boolean hasTooLongLabel(String domain) {
        int labelLength = 0;
        for (int i = 0; i < domain.length(); i = SPF1Utils.nextNameCharacter(domain, i)) {
            if (domain.charAt(i) == '.') {
                labelLength = 0;
            } else if (++labelLength > 63) {
                return true;
            }
        }
        return false;
    }

    /**
     * Set once the sender domain is checked: it is the same for each record of a check
     */
    private static final String ATTRIBUTE_SENDER_DOMAIN_CHECKED = "InitialChecksPolicy.senderDomainChecked";
    
    /**
     * @see org.apache.james.jspf.core.SPFChecker#checkSPF(org.apache.james.jspf.core.SPFSession)
     */
    public DNSLookupContinuation checkSPF(SPFSession spfData)
            throws PermErrorException, TempErrorException, NeutralException,
            NoneException {
        // not read as a DNS name, whose escapes would make it another domain: "escape\d" is no "escaped";
        // checked also when a local policy gave the record, as it matches the domain read so
        boolean senderDomainChecked = spfData.getAttribute(ATTRIBUTE_SENDER_DOMAIN_CHECKED) != null;
        if (!senderDomainChecked && !holdsOnlyHostNameCharacters(spfData.getSenderDomain())) {
            throw new NoneException("Sender domain " + spfData.getSenderDomain() + " is malformed.");
        }

        SPF1Record res = (SPF1Record) spfData.getAttribute(SPF1Utils.ATTRIBUTE_SPF1_RECORD);
        if (res == null) {

            // Initial checks (spec 4.3)
            String currentDomain = spfData.getCurrentDomain();
            if (currentDomain != null && hasTooLongLabel(currentDomain)) {
                throw new NoneException("Domain " + SPF1Utils.abbreviate(currentDomain) + " is malformed (label longer than 63 characters)");
            }

            if (senderDomainChecked) {
                return null;
            }

            if (spfData.getSenderDomain().indexOf('.') < 0) {
                throw new NoneException("Sender domain "+spfData.getSenderDomain()+" is not an FQDN.");
            }
            
            try {
                Name.fromString(spfData.getSenderDomain());
            } catch (TextParseException e) {
                throw new NoneException("Invalid sender domain: "+e.getMessage());
            }
            spfData.setAttribute(ATTRIBUTE_SENDER_DOMAIN_CHECKED, Boolean.TRUE);
        }
        return null;
    }
}