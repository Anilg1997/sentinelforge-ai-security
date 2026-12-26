package com.sentinelforge.osint;

import java.util.List;

/**
 * DNS lookup abstraction. Tests replace this with a stub.
 */
public interface DnsLookup {

    /**
     * @param name domain name
     * @param type record type: A, AAAA, MX, TXT, NS, CNAME
     * @return record values as text, empty list when no record exists
     */
    List<String> lookup(String name, String type);
}
