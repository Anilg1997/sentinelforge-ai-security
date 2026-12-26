package com.sentinelforge.security;

import java.util.UUID;

public record AppUser(UUID id, String username, String passwordHash, String role, boolean enabled) {
}
