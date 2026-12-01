package com.techsophy.tsf.account.idp.dto;

import com.techsophy.tsf.account.idp.DomainAllowlistEntity;

import java.time.Instant;
import java.util.List;

/**
 * API response representation of a {@code tp_domain_allowlist} policy record.
 */
public record DomainAllowlistResponse(
        Long id,
        String domainName,
        String idpAlias,
        boolean autoApprove,
        List<String> defaultRoles,
        Long version,
        Instant createdAt,
        Instant updatedAt
) {

    public DomainAllowlistResponse {
        defaultRoles = defaultRoles == null ? List.of() : List.copyOf(defaultRoles);
    }

    public static DomainAllowlistResponse from(DomainAllowlistEntity entity) {
        return new DomainAllowlistResponse(
                entity.getId(),
                entity.getDomainName(),
                entity.getIdpAlias(),
                entity.isAutoApprove(),
                entity.getDefaultRoles(),
                entity.getOptLockVersion(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }
}
