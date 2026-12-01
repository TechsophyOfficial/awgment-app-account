package com.techsophy.tsf.account.keycloak.role.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Request payload for governed user role assignment ({@code UC-KC-03}).
 */
public record UpdateUserRolesRequest(
        @NotNull(message = "version must not be null")
        Long version,
        @NotNull(message = "roles must not be null")
        @Size(max = 100, message = "roles must not exceed 100 items")
        List<String> roles
) {

    public UpdateUserRolesRequest {
        roles = roles == null ? null : Collections.unmodifiableList(new ArrayList<>(roles));
    }
}
