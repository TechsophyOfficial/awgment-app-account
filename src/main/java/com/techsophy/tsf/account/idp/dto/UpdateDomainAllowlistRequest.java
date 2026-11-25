package com.techsophy.tsf.account.idp.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Request payload for updating a trusted-IdP domain allowlist policy (UC-AUTH-08).
 * Intentionally omits {@code domainName} and {@code idpAlias} so attempts to mutate them fail with
 * {@code 400 IMMUTABLE_FIELD_MODIFICATION}.
 */
public record UpdateDomainAllowlistRequest(
        @NotNull(message = "autoApprove must not be null")
        Boolean autoApprove,
        @Size(max = 100, message = "defaultRoles must not exceed 100 items")
        List<String> defaultRoles,
        @NotNull(message = "version must not be null")
        Long version
) {

    public UpdateDomainAllowlistRequest {
        defaultRoles = defaultRoles == null
                ? null
                : Collections.unmodifiableList(new ArrayList<>(defaultRoles));
    }
}
