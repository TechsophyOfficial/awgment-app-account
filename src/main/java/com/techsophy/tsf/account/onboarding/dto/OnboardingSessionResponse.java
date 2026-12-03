package com.techsophy.tsf.account.onboarding.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserStatus;

/**
 * Deterministic response for {@code POST /accounts/v2/onboarding/session} (UC-AUTH-02).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record OnboardingSessionResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long userId,
        UserStatus status,
        SyncStatus syncStatus,
        boolean tokenRefreshRequired,
        Integer retryAfterSeconds
) {
}
