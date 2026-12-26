package com.sentinelforge.security;

import java.util.UUID;

/**
 * The authenticated caller. Injected into controllers with @AuthenticationPrincipal.
 */
public record AuthenticatedUser(UUID id, String username, String role) {
}
