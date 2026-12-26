package com.sentinelforge.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);

    private final SecretKey key;
    private final long expiryHours;

    public JwtService(
            @Value("${sentinelforge.security.jwt-secret:}") String configuredSecret,
            @Value("${sentinelforge.security.jwt-expiry-hours:8}") long expiryHours) {
        String secret = configuredSecret;
        if (secret == null || secret.length() < 32) {
            byte[] random = new byte[48];
            new SecureRandom().nextBytes(random);
            secret = java.util.Base64.getEncoder().encodeToString(random);
            log.warn("JWT secret is not configured. Generated a temporary secret. Tokens become invalid after restart.");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expiryHours = expiryHours;
    }

    public String issue(AppUser user) {
        Instant now = Instant.now();
        Instant expiry = now.plus(expiryHours, ChronoUnit.HOURS);
        return Jwts.builder()
                .subject(user.id().toString())
                .claim("username", user.username())
                .claim("role", user.role())
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(key)
                .compact();
    }

    public long expiryHours() {
        return expiryHours;
    }

    /**
     * Returns claims for a valid token, or null if the token is invalid or expired.
     */
    public Claims parse(String token) {
        try {
            return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
        } catch (Exception ex) {
            return null;
        }
    }

    public UUID subjectId(Claims claims) {
        return UUID.fromString(claims.getSubject());
    }
}
