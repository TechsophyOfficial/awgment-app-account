package com.techsophy.tsf.account.approval.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserStatus;

/**
 * Response payload for synchronous-first onboarding rejection ({@code UC-AUTH-06}).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record RejectUserResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long id,
        UserStatus status,
        SyncStatus syncStatus,
        String rejectionReason
) {
}
