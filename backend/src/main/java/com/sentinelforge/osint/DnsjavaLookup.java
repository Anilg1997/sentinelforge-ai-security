package com.sentinelforge.osint;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Record;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;

@Component
public class DnsjavaLookup implements DnsLookup {

    @Override
    public List<String> lookup(String name, String type) {
        List<String> values = new ArrayList<>();
        try {
            Lookup lookup = new Lookup(name, Type.value(type));
            lookup.setCache(null);
            SimpleResolver resolver = new SimpleResolver();
            resolver.setTimeout(Duration.ofSeconds(5));
            lookup.setResolver(resolver);
            Record[] records = lookup.run();
            if (records == null) {
                return values;
            }
            for (Record record : records) {
                String text = record.rdataToString().trim();
                if ("MX".equals(type)) {
                    // Format: "<preference> <exchange>."
                    String[] parts = text.split("\\s+");
                    text = parts[parts.length - 1];
                }
                if (text.endsWith(".")) {
                    text = text.substring(0, text.length() - 1);
                }
                if (!text.isBlank()) {
                    values.add(text);
                }
            }
        } catch (Exception ignored) {
            // Lookup failures are reported as empty results. Callers add warnings.
        }
        return values;
    }
}
