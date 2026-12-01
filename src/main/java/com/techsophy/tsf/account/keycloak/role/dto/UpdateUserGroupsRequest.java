package com.techsophy.tsf.account.keycloak.role.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Request payload for governed, ancestor-checked user group assignment ({@code UC-KC-04}).
 */
public record UpdateUserGroupsRequest(
        @NotNull(message = "version must not be null")
        Long version,
        @NotNull(message = "groups must not be null")
        @Size(max = 100, message = "groups must not exceed 100 items")
        List<String> groups
) {

    public UpdateUserGroupsRequest {
        groups = groups == null ? null : Collections.unmodifiableList(new ArrayList<>(groups));
    }
}
