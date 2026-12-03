package com.techsophy.tsf.account.onboarding;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-(tenant, subject) fixed-window limiter for {@code POST /accounts/v2/onboarding/session}.
 *
 * <p>The onboarding route is the only one reachable by users who are not yet ACTIVE, and each call can create a
 * {@code PENDING_APPROVAL} row and trigger Keycloak synchronization. Legitimate clients poll every
 * {@code retryAfterSeconds} (5s, about 12 calls/minute), so the default limit of 30/minute never affects them. This is
 * an in-process safety net per replica; a gateway-level limit is still recommended. Memory is bounded: the window
 * map is cleared whenever it exceeds {@code maxTrackedKeys}.</p>
 */
@Component
public class OnboardingRateLimiter {

    static final long WINDOW_MILLIS = 60_000L;

    private final int limitPerWindow;
    private final int maxTrackedKeys;
    private final Clock clock;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    @Autowired
    public OnboardingRateLimiter(
            @Value("${awgment.security.onboarding-rate-limit-per-minute:30}") int limitPerWindow) {
        this(limitPerWindow, 10_000, Clock.systemUTC());
    }

    OnboardingRateLimiter(int limitPerWindow, int maxTrackedKeys, Clock clock) {
        this.limitPerWindow = limitPerWindow;
        this.maxTrackedKeys = Math.max(1, maxTrackedKeys);
        this.clock = clock;
    }

    /** Returns a limiter that never throttles (used when the limit is disabled with a value {@code <= 0}). */
    static OnboardingRateLimiter unlimited() {
        return new OnboardingRateLimiter(0, 1, Clock.systemUTC());
    }

    public void acquire(String tenantRealm, String subject) {
        if (limitPerWindow <= 0) {
            return;
        }
        if (windows.size() > maxTrackedKeys) {
            windows.clear();
        }
        long now = clock.millis();
        String key = tenantRealm + '\u0000' + subject;
        Window window = windows.compute(key, (k, current) -> {
            if (current == null || now - current.startMillis() >= WINDOW_MILLIS) {
                return new Window(now, 1);
            }
            return new Window(current.startMillis(), current.count() + 1);
        });
        if (window.count() > limitPerWindow) {
            long retryAfter = Math.max(1L, (window.startMillis() + WINDOW_MILLIS - now + 999L) / 1000L);
            throw new ApiException(
                    ApiErrorCode.RATE_LIMIT_EXCEEDED,
                    "Too many onboarding requests. Retry after " + retryAfter + " seconds.",
                    retryAfter
            );
        }
    }

    private record Window(long startMillis, int count) {
    }
}
