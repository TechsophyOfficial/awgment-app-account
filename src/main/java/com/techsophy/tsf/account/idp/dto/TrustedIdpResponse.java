package com.techsophy.tsf.account.idp.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.techsophy.tsf.account.idp.TrustedIdpEntity;

import java.time.Instant;

/**
 * API response representation of a {@code tp_trusted_idp} configuration record.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record TrustedIdpResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long id,
        String idpAlias,
        String externalTenantId,
        String tenantClaimName,
        boolean enabled,
        Long version,
        Instant createdAt,
        Instant updatedAt
) {

    public static TrustedIdpResponse from(TrustedIdpEntity entity) {
        return new TrustedIdpResponse(
                entity.getId(),
                entity.getIdpAlias(),
                entity.getExternalTenantId(),
                entity.getTenantClaimName(),
                entity.isEnabled(),
                entity.getOptLockVersion(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }
}
