package com.techsophy.tsf.account.group.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Operator request payload for creating an Awgment-managed enterprise group ({@code UC-GRP-01}).
 * Intentionally excludes lifecycle/governance fields ({@code id}, {@code groupId}, {@code origin},
 * {@code protectedGroup}, {@code status}, {@code desiredRoles}) so mass-assignment attempts fail
 * with {@code 400 IMMUTABLE_FIELD_MODIFICATION}.
 */
public record CreateGroupRequest(
        @NotBlank(message = "name must not be blank")
        @Size(min = 1, max = 100, message = "name must not exceed 100 characters")
        @Pattern(
                regexp = "^[^\\p{Cntrl}/]+$",
                message = "name must not contain '/' or control characters"
        )
        String name,
        @Size(max = 500, message = "description must not exceed 500 characters")
        String description
) {
}
