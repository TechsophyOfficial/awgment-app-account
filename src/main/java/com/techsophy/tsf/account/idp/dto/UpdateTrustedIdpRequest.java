package com.techsophy.tsf.account.idp.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Request payload for updating a tenant-scoped trusted external identity provider pin (UC-AUTH-07).
 * Intentionally omits {@code idpAlias} so attempts to mutate it fail with {@code 400 IMMUTABLE_FIELD_MODIFICATION}.
 */
public record UpdateTrustedIdpRequest(
        @Size(max = 128, message = "externalTenantId must not exceed 128 characters")
        String externalTenantId,
        @Size(max = 64, message = "tenantClaimName must not exceed 64 characters")
        String tenantClaimName,
        @NotNull(message = "enabled must not be null")
        Boolean enabled,
        @NotNull(message = "version must not be null")
        Long version
) {
}
