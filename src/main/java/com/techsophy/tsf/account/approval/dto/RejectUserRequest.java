package com.techsophy.tsf.account.approval.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Approver request payload for rejecting a {@code PENDING_APPROVAL} user ({@code UC-AUTH-06}).
 */
public record RejectUserRequest(
        @NotNull(message = "version must not be null")
        Long version,
        @NotBlank(message = "reason must not be blank")
        @Size(max = 500, message = "reason must not exceed 500 characters")
        String reason
) {
}
