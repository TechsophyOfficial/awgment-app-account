package com.techsophy.tsf.account.approval.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Approver request payload for approving a {@code PENDING_APPROVAL} or {@code REJECTED} user ({@code UC-AUTH-05}).
 * Intentionally excludes privileged lifecycle/identity fields so unknown-field injection fails with
 * {@code 400 IMMUTABLE_FIELD_MODIFICATION}.
 */
public record ApproveUserRequest(
        @NotNull(message = "version must not be null")
        Long version,
        @Size(max = 100, message = "roles must not exceed 100 items")
        List<String> roles,
        @Size(max = 100, message = "groups must not exceed 100 items")
        List<String> groups,
        Boolean confirmUnverifiedIdentity,
        @Size(max = 500, message = "attestationNote must not exceed 500 characters")
        String attestationNote
) {

    public ApproveUserRequest {
        roles = roles == null ? null : Collections.unmodifiableList(new ArrayList<>(roles));
        groups = groups == null ? null : Collections.unmodifiableList(new ArrayList<>(groups));
    }
}
