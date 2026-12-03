package com.techsophy.tsf.account.group.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Operator request payload for governed group role assignment ({@code UC-GRP-05}).
 */
public record UpdateGroupRolesRequest(
        @NotNull(message = "version must not be null")
        Long version,
        @NotNull(message = "roles must not be null")
        @Size(max = 100, message = "roles must not exceed 100 items")
        List<String> roles
) {

    public UpdateGroupRolesRequest {
        roles = roles == null ? null : Collections.unmodifiableList(new ArrayList<>(roles));
    }
}
