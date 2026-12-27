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

package org.apache.james.jspf.wiring;


import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * This class associates "Enabling interfaces" to the service that provides the
 * dependency.
 */
public class WiringServiceTable extends Hashtable<Class<?>,Object> implements WiringService {

    private static final long serialVersionUID = -9151935136150279119L;

    /**
     * The setter of an enabling interface: its only declared method
     */
    private static final class Setter {
        private static final MethodType TYPE = MethodType.methodType(void.class, Object.class, Object.class);

        private final Class<?> enablingClass;
        private final MethodHandle handle;
        private final Exception failure;

        private Setter(Class<?> enablingClass, Method method) {
            MethodHandle handle = null;
            Exception failure = null;
            try {
                handle = MethodHandles.lookup().unreflect(method).asType(TYPE);
            } catch (IllegalAccessException | RuntimeException e) {
                // not a setter that can be called: reported when there is a service to give it
                failure = e;
            }
            this.enablingClass = enablingClass;
            this.handle = handle;
            this.failure = failure;
        }

        private void set(Object component, Object service) throws WiringServiceException {
            if (handle == null) {
                throw new WiringServiceException("Unable to invoke enabled service: " + enablingClass, failure);
            }
            try {
                handle.invokeExact(component, service);
            } catch (Exception e) {
                throw new WiringServiceException("Unable to invoke enabled service: " + enablingClass, e);
            } catch (Throwable e) {
                throw new WiringServiceException("Unable to invoke enabled service: " + enablingClass, new Exception(e));
            }
        }
    }

    /**
     * The setters of a component class: those of its supertypes with only one declared method, whether the table has a
     * service for them or not. The supertypes of a class never change: no need to follow put and remove.
     */
    private static final ClassValue<Setter[]> SETTERS = new ClassValue<Setter[]>() {
        @Override
        protected Setter[] computeValue(Class<?> componentClass) {
            Set<Class<?>> supertypes = new LinkedHashSet<>();
            for (Class<?> c = componentClass; c != null; c = c.getSuperclass()) {
                supertypes.add(c);
                addInterfaces(c, supertypes);
            }
            List<Setter> setters = new ArrayList<>();
            for (Class<?> supertype : supertypes) {
                Method[] methods = supertype.getDeclaredMethods();
                if (methods.length == 1) {
                    setters.add(new Setter(supertype, methods[0]));
                }
            }
            return setters.toArray(new Setter[0]);
        }

        private void addInterfaces(Class<?> c, Set<Class<?>> supertypes) {
            for (Class<?> i : c.getInterfaces()) {
                if (supertypes.add(i)) {
                    addInterfaces(i, supertypes);
                }
            }
        }
    };

    /**
     * @see org.apache.james.jspf.wiring.WiringService#wire(java.lang.Object)
     */
    public void wire(Object component) throws WiringServiceException {
        for (Setter setter : SETTERS.get(component.getClass())) {
            Object service = get(setter.enablingClass);
            if (service != null) {
                setter.set(component, service);
            }
        }
    }

}
