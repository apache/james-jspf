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

import java.net.UnknownHostException;

import org.apache.james.jspf.core.exceptions.PermErrorException;
import org.xbill.DNS.Address;

public class IPAddr {

    // Default IP4

    private static final int MASK8 = 255;

    private static final int MASK16 = 65535;

    private int[] address = new int[4];

    private int[] mask = new int[4];

    private int maskLength = 32;

    private int ipLength = 4;

    private int ipRun = 4;

    private String ipJoiner = ".";

    // Allow factory creates only
    private IPAddr() {

    }

    /**
     * Get ipAddress for the given String and netmask
     * 
     * @param netAddress
     *            The ipAddress given as String
     * @param maskLength
     *            The netmask
     * @return IpAddress AAn Arraylist which contains all ipAddresses
     * @throws PermErrorException
     *             on error
     */
    public static IPAddr getAddress(String netAddress, int maskLength)
            throws PermErrorException {
        IPAddr returnAddress = new IPAddr();
        returnAddress.stringToInternal(netAddress);
        returnAddress.setMask(maskLength);
        return returnAddress;
    }

    /**
     * 
     * @see #getAddress(String, int)
     */
    public static IPAddr getAddress(String netAddress)
            throws PermErrorException {
        IPAddr returnAddress = new IPAddr();
        returnAddress.stringToInternal(netAddress);
        returnAddress.setMask(returnAddress.maskLength);
        return returnAddress;
    }

    /**
     * Get the address of an ip6 network. Unlike {@link #getAddress(String, int)}, an IPv4-mapped
     * address (::ffff:a.b.c.d) stays an IPv6 address: its prefix length counts the 96 bits before
     * the IPv4 part.
     *
     * @param netAddress
     *            The IPv6 address
     * @param maskLength
     *            The netmask
     * @return the IPv6 address
     * @throws PermErrorException
     *             on error
     */
    public static IPAddr getIP6Address(String netAddress, int maskLength)
            throws PermErrorException {
        IPAddr returnAddress = new IPAddr();
        returnAddress.stringToInternal(netAddress);
        if (returnAddress.ipLength == 4) {
            int[] ip4Address = returnAddress.address;
            returnAddress.setIP6Defaults();
            returnAddress.address[5] = 0xffff;
            returnAddress.address[6] = (ip4Address[0] & 0xff) * 256 + (ip4Address[1] & 0xff);
            returnAddress.address[7] = (ip4Address[2] & 0xff) * 256 + (ip4Address[3] & 0xff);
        }
        returnAddress.setMask(maskLength);
        return returnAddress;
    }

    /**
     * @return true for an IPv4 address, or an IPv4-mapped one read as such
     */
    boolean isIPv4() {
        return ipLength == 4;
    }

    /**
     * Check if a the Object is instance of this class
     * 
     * @param data
     *            The object to check
     * @return true or false
     */
    public static boolean isIPAddr(String data) {
        try {
            getAddress(data);
            return true;
        } catch (PermErrorException e) {
            return false;
        }
    }

    /**
     * Set default values for ipv6
     * 
     */
    private void setIP6Defaults() {
        ipLength = 16;
        ipJoiner = ":";
        address = new int[8];
        mask = new int[8];
        ipRun = 8;
    }

    /**
     * create series of 16 bit masks for each ip block
     * 
     * @param maskLength
     *            The netmask
     */
    public void setMask(int maskLength) {
        int startMask;
        int shift;
        int maskSize;

        this.maskLength = maskLength;
        if (ipLength == 4) {
            if (!((maskLength > -1) && (maskLength < 33))) {
                maskLength = 32;
            }
            maskSize = 8;
            startMask = (maskLength - 1) / maskSize;
        } else {
            if (!((maskLength > -1) && (maskLength < 129))) {
                maskLength = 128;
            }
            maskSize = 16;
            startMask = (maskLength - 1) / maskSize;
        }

        for (int i = 0; i < ipRun; i++) {
            // full mask
            if (i < startMask) {
                mask[i] = MASK16;
                // variable mask
            } else if (i == startMask) {
                shift = ((i + 1) * maskSize) - maskLength;
                mask[i] = (MASK16 << shift) & MASK16;
                // no mask
            } else {
                mask[i] = 0;
            }
        }
    }

    /**
     * Strip the last char of a string when it ends with a dot
     * 
     * @param data
     *            The String where the dot should removed
     * @return modified The Given String with last char stripped
     */
    public static String stripDot(String data) {

        data = data.trim();

        if (data.endsWith(".")) {
            return data.substring(0, data.length() - 1);
        } else {
            return data;
        }

    }

    /**
     * Convert ipAddress to a byte Array which represent the ipAddress
     * 
     * @param netAddress
     *            The ipAddress we should convert
     * @throws PermErrorException
     *             on error
     */
    private void stringToInternal(String netAddress) throws PermErrorException {
        if (netAddress == null) {
            throw new PermErrorException("Not a valid address: " + netAddress);
        }
        try {
            // an IPv4 address is validated and converted in one pass
            byte[] bytes = Inet6Util.parseIPV4Address(netAddress);
            if (bytes == null) {
                // createByteArrayFromIP6AddressString expects a valid address: it fails on "" or "[",
                // ignores a group without ":" or "." ("2" read as ::), and writes past its array on
                // too many groups
                if (!Inet6Util.isValidIP6Address(netAddress)) {
                    throw new PermErrorException("Not a valid address: " + netAddress);
                }
                bytes = Inet6Util.createByteArrayFromIP6AddressString(netAddress);
            }

            if (bytes.length == 4) {
                for (int i = 0; i < bytes.length; i++) {
                    address[i] = bytes[i];
                }
            } else if (bytes.length == 16) {
                setIP6Defaults();
                for (int i = 0; i < bytes.length / 2; i++) {
                    address[i] = unsigned(bytes[i * 2]) * 256
                            + unsigned(bytes[i * 2 + 1]);
                }
            } else {
                throw new PermErrorException("Not a valid address: " + netAddress);
            }
        } catch (NumberFormatException e) {
            throw new PermErrorException("Not a valid address: " + netAddress);
        }
    }

    private static final char[] HEX_DIGITS = "0123456789ABCDEF".toCharArray();

    /**
     * @param group a group of an address
     * @param nibble the position of a hexadecimal digit of its last 16 bits, from the left, 0 to 3
     * @return this digit, in upper case
     */
    private static char hexDigit(int group, int nibble) {
        return HEX_DIGITS[(group >> (4 * (3 - nibble))) & 0xf];
    }

    private static void appendHex(StringBuilder out, int group) {
        for (int nibble = 0; nibble < 4; nibble++) {
            out.append(hexDigit(group, nibble));
        }
    }

    /**
     * @see #getInAddress(String)
     */
    public String getIPAddress() {
        return getIPAddress(address);
    }

    /**
     * Get ip Address from given int Array
     * 
     * @param addressData
     *            The int Array
     * @return ipAddress The ipAddress
     */
    private String getIPAddress(int[] addressData) {
        StringBuilder createAddress = new StringBuilder(39);
        int[] workingAddress;

        // convert internal address to 8 bit
        if (ipLength == 4) {
            workingAddress = get8BitAddress(addressData);
            // create IP string
            createAddress.append(workingAddress[0]);
            for (int i = 1; i < ipRun; i++) {
                createAddress.append(ipJoiner).append(workingAddress[i]);
            }
            // leave internal address as 16 bit
        } else {
            workingAddress = addressData;
            // create IP string
            appendHex(createAddress, workingAddress[0]);
            for (int i = 1; i < ipRun; i++) {
                createAddress.append(ipJoiner);
                appendHex(createAddress, workingAddress[i]);
            }
        }

        return createAddress.toString();
    }

    /**
     * 
     * @see #getIPAddress(int[])
     */
    public String getMaskedIPAddress() {
        return getIPAddress(maskedAddress(address, mask));
    }

    /**
     * Compares the addresses as numbers, under the mask of this address: the same result as
     * comparing the getMaskedIPAddress Strings when both have the mask of this one, without
     * formatting them.
     *
     * @param other
     *            the address to compare
     * @return true when other is of the same family (IPv4 or IPv6) and its masked address is the
     *         masked address of this one
     */
    public boolean matchesMasked(IPAddr other) {
        if (ipLength != other.ipLength) {
            return false;
        }
        for (int i = 0; i < ipRun; i++) {
            int thisPart = address[i] & mask[i];
            int otherPart = other.address[i] & mask[i];
            if (ipLength == 4) {
                // the octets of an IPv4 address are kept as signed bytes, as get8BitAddress reads them
                thisPart &= MASK8;
                otherPart &= MASK8;
            }
            if (thisPart != otherPart) {
                return false;
            }
        }
        return true;
    }

    /**
     * Compares the addresses as {@link #matchesMasked(IPAddr)} does, without building an IPAddr for an IPv4 address
     *
     * @param other
     *            the address to compare
     * @return true when other is of the same family (IPv4 or IPv6) and its masked address is the
     *         masked address of this one
     * @throws PermErrorException
     *             when other is not a valid address
     */
    public boolean matchesMasked(String other) throws PermErrorException {
        long ip4Address = ipLength == 4 && other != null ? Inet6Util.parseIPV4AddressAsLong(other) : -1;
        if (ip4Address < 0) {
            return matchesMasked(getAddress(other));
        }
        for (int i = 0; i < ipRun; i++) {
            int otherPart = (int) (ip4Address >> (8 * (ipRun - 1 - i)));
            if (((address[i] ^ otherPart) & mask[i] & MASK8) != 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * Return the NibbleFormat of the IPAddr
     * 
     * @return ipAddress The ipAddress in nibbleFormat 
     */
    public String getNibbleFormat() {
        return getNibbleFormat(address);
    }
    
    private String getNibbleFormat(int[] address) {
        // 4 digits per group, and a dot between the digits
        char[] nibbles = new char[address.length * 8 - 1];
        for (int i = 0; i < address.length * 4; i++) {
            if (i > 0) {
                nibbles[2 * i - 1] = '.';
            }
            nibbles[2 * i] = hexDigit(address[i / 4], i % 4);
        }
        return new String(nibbles);
    }

    /**
     * Get reverse ipAddress
     * 
     * @return reverse ipAddress
     */
    public String getReverseIP() {
        if(isIPV6(getIPAddress())) {
            StringBuffer ip6 = new StringBuffer(getNibbleFormat());
            return ip6.reverse().append(".ip6.arpa").toString();     
        }
        return (getIPAddress(reverseIP(address)) + ".in-addr.arpa");
    }

    /**
     * Converts 16 bit representation to 8 bit for IP4
     * 
     * @param addressData
     *            The given int Array
     * @return converted String
     */
    private int[] get8BitAddress(int[] addressData) {
        int[] convertAddress = new int[4];
        for (int i = 0; i < ipRun; i++) {
            convertAddress[i] = addressData[i] & MASK8;
        }
        return convertAddress;
    }

    /**
     * Create a masked address given an address and mask
     * 
     * @param addressData
     *            The int Array represent the ipAddress
     * @param maskData
     *            The int array represent the mask
     * @return maskedAddress
     */
    private int[] maskedAddress(int[] addressData, int[] maskData) {
        int[] maskedAddress = new int[ipLength];

        for (int i = 0; i < ipRun; i++) {
            maskedAddress[i] = addressData[i] & maskData[i];
        }
        return maskedAddress;
    }

    /**
     * Reverses internal address
     * 
     * @param addressData
     *            The int array represent the ipAddress
     * @return reverseIP
     */
    private int[] reverseIP(int[] addressData) {
        int[] reverseIP = new int[ipLength];
        int temp;
        for (int i = 0; i < ipRun; i++) {
            temp = addressData[i];
            reverseIP[i] = addressData[(ipRun - 1) - i];
            reverseIP[(ipRun - 1) - i] = temp;
        }
        return reverseIP;
    }

    /**
     * Get mask length
     * 
     * @return maskLength
     */
    public int getMaskLength() {
        return maskLength;
    }

    
    public String toString() {
        return getIPAddress();
    }

    private int unsigned(byte data) {
        return data >= 0 ? data : 256 + data;
    }

    /**
     * This method return the InAddress for the given ip.
     * 
     * @param ipAddress -
     *            ipAddress that should be processed
     * @return the inAddress (in-addr or ip6)
     * @throws PermErrorException
     *             if the ipAddress is not valid (rfc conform)
     */
    public static String getInAddress(String ipAddress)
            throws PermErrorException {
        if (ipAddress == null) {
            throw new PermErrorException(
                    "IP is not a valid ipv4 or ipv6 address");
        } else if (Inet6Util.isValidIPV4Address(ipAddress)) {
            return "in-addr";
        } else if (Inet6Util.isValidIP6Address(ipAddress)) {
            return "ip6";
        } else {
            throw new PermErrorException(
                    "IP is not a valid ipv4 or ipv6 address");
        }
    }

    /**
     * Check if the given IP is valid. Works with ipv4 and ip6
     * 
     * @param ip
     *            The ipaddress to check
     * @return true or false
     */
    public static boolean isValidIP(String ip) {
        return ip != null
                && (Inet6Util.isValidIPV4Address(ip) || Inet6Util
                        .isValidIP6Address(ip));
    }
    
    /**
     * Return if the given ipAddress is ipv6
     * 
     * @param ip The ipAddress
     * @return true or false
     */
    public static boolean isIPV6(String ip) {
        return Inet6Util.isValidIP6Address(ip);
    }

    /**
     * This method try to covnert an ip address to an easy readable ip. See
     * http://java.sun.com/j2se/1.4.2/docs/api/java/net/Inet6Address.html for
     * the format it returns. For ipv4 it make no convertion
     * 
     * @param ip
     *            The ip which should be tried to convert
     * @return ip The converted ip
     */
    public static String getReadableIP(String ip) {

        // Convert the ip if its an ipv6 ip. For ipv4 no conversion is needed
        if (Inet6Util.isValidIP6Address(ip)) {
            try {
                return getConvertedIP(ip);
            } catch (UnknownHostException e) {
                // ignore this
            }
        }
        return ip;
    }
    
    private static String getConvertedIP(String ip) throws UnknownHostException {
        // Convert the ip if its an ipv6 ip. For ipv4 no conversion is needed
        return Address.getByName(ip).getHostAddress();
    }
    
    /**
     * This method convert the given ip to the proper format. Convertion will only done if the given ipAddress is ipv6 and ipv4-mapped
     * 
     * This must be done to correct handle IPv4-mapped-addresses. 
     * See: http://java.sun.com/j2se/1.4.2/docs/api/java/net/Inet6Address.html
     *
     * Special IPv6 address:
     *  IPv4-mapped address:     
     *      Of the form::ffff:w.x.y.z, this IPv6 address is used to represent an IPv4 address. It allows 
     *      the native program to use the same address data structure and also the same socket when 
     *      communicating with both IPv4 and IPv6 nodes. In InetAddress and Inet6Address, it is used 
     *      for internal representation; it has no functional role. Java will never return an IPv4-mapped address. 
     *      These classes can take an IPv4-mapped address as input, both in byte array and text representation. 
     *       However, it will be converted into an IPv4 address.
     * @param ip the ipAddress to convert
     * @return return converted ip
     * @throws PermErrorException if the given ipAddress is invalid
     */
    public static String getProperIpAddress(String ip) throws PermErrorException {
        // a zoned address (fe80::1%1, RFC 4007) is not global, so not IPv4-mapped: kept as given
        if (isIPV6(ip) && ip.indexOf('%') < 0) {
            // read as an IPv4 address when in ::ffff:0:0/96, whatever its form: with a 0 octet, its
            // last 32 bits in hex (::ffff:c000:201), or without "::" (0:0:0:0:0:ffff:192.0.2.1)
            IPAddr address = getAddress(ip);
            if (address.ipLength == 4) {
                return address.getIPAddress();
            }
        }
        return ip;
        
    }

}