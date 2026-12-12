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

package org.apache.james.jspf.executor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.Collections;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

public class ResponseQueueImplTest {

    @Test(timeout = 10000)
    public void removeResponseShouldKeepWaitingOnAWakeupWithoutResponse() throws Exception {
        StagedMultipleSPFExecutor.ResponseQueueImpl queue = new StagedMultipleSPFExecutor.ResponseQueueImpl();
        CompletableFuture<IResponse> removed = new CompletableFuture<>();
        Thread consumer = new Thread(() -> removed.complete(queue.removeResponse()));
        consumer.start();
        awaitWaiting(consumer);

        // a wakeup with no response, as a spurious one
        synchronized (queue) {
            queue.notifyAll();
        }
        Thread.sleep(100);
        assertFalse(removed.isDone());

        IResponse response = new IResponseImpl(1, Collections.<String>emptyList());
        queue.insertResponse(response);

        assertSame(response, removed.get(5, TimeUnit.SECONDS));
    }

    @Test(timeout = 10000)
    public void removeResponseShouldReturnNullWhenInterrupted() throws Exception {
        StagedMultipleSPFExecutor.ResponseQueueImpl queue = new StagedMultipleSPFExecutor.ResponseQueueImpl();
        CompletableFuture<IResponse> removed = new CompletableFuture<>();
        CompletableFuture<Boolean> interrupted = new CompletableFuture<>();
        Thread consumer = new Thread(() -> {
            removed.complete(queue.removeResponse());
            interrupted.complete(Thread.currentThread().isInterrupted());
        });
        consumer.start();
        awaitWaiting(consumer);

        consumer.interrupt();

        assertNull(removed.get(5, TimeUnit.SECONDS));
        assertTrue(interrupted.get(5, TimeUnit.SECONDS));
        assertEquals(0, queue.size());
    }

    private static void awaitWaiting(Thread thread) throws InterruptedException {
        while (thread.getState() != Thread.State.WAITING) {
            Thread.sleep(10);
        }
    }
}
