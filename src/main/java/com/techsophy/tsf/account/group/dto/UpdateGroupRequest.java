package com.techsophy.tsf.account.group.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Operator request payload for updating mutable group metadata ({@code UC-GRP-01}).
 * Strictly excludes {@code origin}, {@code protectedGroup}, {@code status}, {@code groupId}, and
 * {@code desiredRoles} so unknown-field injection fails with {@code 400 IMMUTABLE_FIELD_MODIFICATION}.
 */
public record UpdateGroupRequest(
        @Size(max = 100, message = "name must not exceed 100 characters")
        @Pattern(
                regexp = "^(?=.*\\S)[^\\p{Cntrl}/]+$",
                message = "name must not be blank or contain '/' or control characters"
        )
        String name,
        @Size(max = 500, message = "description must not exceed 500 characters")
        String description,
        @NotNull(message = "version must not be null")
        Long version
) {
}
