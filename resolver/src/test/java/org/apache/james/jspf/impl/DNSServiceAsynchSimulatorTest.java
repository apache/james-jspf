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

import java.lang.reflect.Field;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.apache.james.jspf.core.DNSRequest;
import org.apache.james.jspf.core.DNSService;
import org.apache.james.jspf.executor.IResponse;
import org.apache.james.jspf.executor.IResponseQueue;
import org.apache.james.jspf.helpers.FakeResolver;
import org.junit.Test;

public class DNSServiceAsynchSimulatorTest {

    private static final class ResponseQueue extends LinkedList<IResponse> implements IResponseQueue {
        private final transient CompletableFuture<IResponse> answer;

        private ResponseQueue(CompletableFuture<IResponse> answer) {
            this.answer = answer;
        }

        @Override
        public IResponse removeResponse() {
            throw new UnsupportedOperationException();
        }

        @Override
        public void insertResponse(IResponse response) {
            answer.complete(response);
        }
    }

    private static Object field(Object target, String name) throws Exception {
        Field field = DNSServiceAsynchSimulator.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void awaitWaiting(Thread thread) throws InterruptedException {
        while (thread.getState() != Thread.State.WAITING) {
            Thread.sleep(10);
        }
    }

    @Test(timeout = 10000)
    public void aLookupShouldBeAnsweredAfterAWakeupWithoutRequest() throws Exception {
        List<String> records = Collections.singletonList("192.0.2.1");
        DNSService dnsService = new DNSServiceXBillImpl(new FakeResolver()) {
            @Override
            public List<String> getRecords(DNSRequest request) {
                return records;
            }
        };
        DNSServiceAsynchSimulator simulator = new DNSServiceAsynchSimulator(dnsService, false);
        Object queue = field(simulator, "queue");
        Thread worker = (Thread) field(simulator, "worker");
        awaitWaiting(worker);

        // as a spurious wakeup
        synchronized (queue) {
            queue.notifyAll();
        }
        Thread.sleep(100);

        CompletableFuture<IResponse> answer = new CompletableFuture<>();
        IResponseQueue responses = new ResponseQueue(answer);
        simulator.getRecordsAsynch(new DNSRequest("example.com", DNSRequest.A), 1, responses);

        assertEquals(records, answer.get(5, TimeUnit.SECONDS).getValue());
    }
}
