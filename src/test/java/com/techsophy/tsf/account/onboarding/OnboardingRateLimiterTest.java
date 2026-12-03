package com.techsophy.tsf.account.onboarding;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OnboardingRateLimiterTest {

    private static final class MutableClock extends Clock {
        private final AtomicLong millis = new AtomicLong(1_000_000L);

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }

        void advance(long ms) {
            millis.addAndGet(ms);
        }
    }

    @Test
    void shouldThrottlePerTenantAndSubjectWithinWindowAndResetAfterIt() {
        MutableClock clock = new MutableClock();
        OnboardingRateLimiter limiter = new OnboardingRateLimiter(3, 100, clock);

        for (int i = 0; i < 3; i++) {
            limiter.acquire("acme", "sub-1");
        }
        clock.advance(20_000L);
        assertThatThrownBy(() -> limiter.acquire("acme", "sub-1"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException api = (ApiException) ex;
                    assertThat(api.errorCode()).isEqualTo(ApiErrorCode.RATE_LIMIT_EXCEEDED);
                    assertThat(api.retryAfterSeconds()).isEqualTo(40L);
                });

        // Independent keys: other subject, and same subject in another tenant
        assertThatCode(() -> limiter.acquire("acme", "sub-2")).doesNotThrowAnyException();
        assertThatCode(() -> limiter.acquire("globex", "sub-1")).doesNotThrowAnyException();

        // New window after 60s
        clock.advance(OnboardingRateLimiter.WINDOW_MILLIS);
        assertThatCode(() -> limiter.acquire("acme", "sub-1")).doesNotThrowAnyException();
    }

    @Test
    void shouldBoundMemoryAndSupportDisabledLimit() {
        MutableClock clock = new MutableClock();
        OnboardingRateLimiter limiter = new OnboardingRateLimiter(1, 2, clock);
        limiter.acquire("acme", "a");
        limiter.acquire("acme", "b");
        limiter.acquire("acme", "c");
        // Map exceeded maxTrackedKeys -> cleared, so "a" gets a fresh window instead of a 429
        assertThatCode(() -> limiter.acquire("acme", "a")).doesNotThrowAnyException();

        OnboardingRateLimiter disabled = new OnboardingRateLimiter(0, 0, clock);
        for (int i = 0; i < 100; i++) {
            disabled.acquire("acme", "x");
        }
        OnboardingRateLimiter unlimited = OnboardingRateLimiter.unlimited();
        assertThatCode(() -> unlimited.acquire("acme", "x")).doesNotThrowAnyException();
        assertThatCode(() -> new OnboardingRateLimiter(30)).doesNotThrowAnyException();
    }
}
