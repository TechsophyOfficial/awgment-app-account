package com.techsophy.tsf.account.idp.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for registering a tenant-scoped trusted external identity provider pin (UC-AUTH-07).
 */
public record CreateTrustedIdpRequest(
        @NotBlank(message = "idpAlias must not be blank")
        @Size(max = 100, message = "idpAlias must not exceed 100 characters")
        String idpAlias,
        @Size(max = 128, message = "externalTenantId must not exceed 128 characters")
        String externalTenantId,
        @Size(max = 64, message = "tenantClaimName must not exceed 64 characters")
        String tenantClaimName,
        Boolean enabled
) {

    public CreateTrustedIdpRequest {
        enabled = enabled != null ? enabled : Boolean.TRUE;
    }
}
