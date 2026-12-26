package com.sentinelforge.security;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final Set<String> ROLES = Set.of("ADMIN", "ANALYST", "VIEWER");

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final String bootstrapUsername;
    private final String bootstrapPassword;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, JwtService jwtService,
                       AuditService auditService,
                       @Value("${sentinelforge.bootstrap.admin-username:admin}") String bootstrapUsername,
                       @Value("${sentinelforge.bootstrap.admin-password:}") String bootstrapPassword) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.bootstrapUsername = bootstrapUsername;
        this.bootstrapPassword = bootstrapPassword;
    }

    /**
     * Creates the first admin user on a fresh database.
     * The password comes from the environment. If absent, a random password is generated and logged once.
     */
    @EventListener(ApplicationReadyEvent.class)
    public void bootstrapAdmin() {
        if (userRepository.count() > 0) {
            return;
        }
        String password = bootstrapPassword;
        boolean generated = false;
        if (password == null || password.length() < 12) {
            byte[] bytes = new byte[12];
            new SecureRandom().nextBytes(bytes);
            password = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
            generated = true;
        }
        userRepository.insert(bootstrapUsername, passwordEncoder.encode(password), "ADMIN");
        if (generated) {
            log.warn("Created admin user '{}' with generated password: {}  (set SENTINEL_ADMIN_PASSWORD to choose your own)",
                    bootstrapUsername, password);
        } else {
            log.info("Created admin user '{}' from configured bootstrap password", bootstrapUsername);
        }
        auditService.record(null, "system", "USER_BOOTSTRAPPED", "user", bootstrapUsername, Map.of("role", "ADMIN"));
    }

    public Map<String, Object> login(String username, String password) {
        AppUser user = userRepository.findByUsername(username)
                .filter(AppUser::enabled)
                .orElseThrow(() -> new ApiException(org.springframework.http.HttpStatus.UNAUTHORIZED,
                        "Invalid username or password"));
        if (!passwordEncoder.matches(password, user.passwordHash())) {
            throw new ApiException(org.springframework.http.HttpStatus.UNAUTHORIZED, "Invalid username or password");
        }
        String token = jwtService.issue(user);
        auditService.record(user.id(), user.username(), "LOGIN", "user", user.id().toString(), Map.of());
        return Map.of(
                "token", token,
                "username", user.username(),
                "role", user.role(),
                "expiresAt", Instant.now().plusSeconds(jwtService.expiryHours() * 3600).toString());
    }

    public Map<String, Object> createUser(AuthenticatedUser actor, String username, String password, String role) {
        if (username == null || username.isBlank() || username.length() > 80) {
            throw ApiException.badRequest("username is required and must be at most 80 characters");
        }
        if (password == null || password.length() < 12) {
            throw ApiException.badRequest("password must have at least 12 characters");
        }
        String normalizedRole = role == null ? "VIEWER" : role.toUpperCase();
        if (!ROLES.contains(normalizedRole)) {
            throw ApiException.badRequest("role must be ADMIN, ANALYST or VIEWER");
        }
        if (userRepository.findByUsername(username).isPresent()) {
            throw ApiException.conflict("Username already exists");
        }
        AppUser created = userRepository.insert(username, passwordEncoder.encode(password), normalizedRole);
        auditService.record(actor.id(), actor.username(), "USER_CREATED", "user", created.id().toString(),
                Map.of("username", username, "role", normalizedRole));
        return Map.of("id", created.id(), "username", created.username(), "role", created.role());
    }

    public List<Map<String, Object>> listUsers() {
        return userRepository.findAll().stream()
                .map(u -> Map.<String, Object>of("id", u.id(), "username", u.username(), "role", u.role(),
                        "enabled", u.enabled()))
                .toList();
    }
}
