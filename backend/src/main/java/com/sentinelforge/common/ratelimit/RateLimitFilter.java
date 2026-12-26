package com.sentinelforge.common.ratelimit;

import com.sentinelforge.security.AuthenticatedUser;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Simple per-user sliding-window rate limit.
 * Active operations (scan run, agent run, import) have a stricter limit than reads.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private final Map<String, Deque<Long>> windows = new ConcurrentHashMap<>();
    private final int readsPerMinute;
    private final int activePerMinute;

    public RateLimitFilter(
            @Value("${sentinelforge.ratelimit.reads-per-minute:240}") int readsPerMinute,
            @Value("${sentinelforge.ratelimit.active-per-minute:20}") int activePerMinute) {
        this.readsPerMinute = readsPerMinute;
        this.activePerMinute = activePerMinute;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof AuthenticatedUser user) {
            String path = request.getRequestURI();
            boolean active = "POST".equalsIgnoreCase(request.getMethod())
                    && (path.contains("/assessments/") && path.endsWith("/run")
                    || path.contains("/agents/") && path.endsWith("/run")
                    || path.contains("/imports/")
                    || path.contains("/ml/")
                    || path.contains("/reports"));
            int limit = active ? activePerMinute : readsPerMinute;
            String key = user.id() + ":" + (active ? "active" : "read");
            if (!allow(key, limit)) {
                response.setStatus(429);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Rate limit exceeded. Try again soon.\"}");
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private boolean allow(String key, int limit) {
        long now = System.currentTimeMillis();
        Deque<Long> window = windows.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (window) {
            while (!window.isEmpty() && now - window.peekFirst() > 60_000) {
                window.pollFirst();
            }
            if (window.size() >= limit) {
                return false;
            }
            window.addLast(now);
            return true;
        }
    }
}
