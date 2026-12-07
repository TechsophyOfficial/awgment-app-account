package com.techsophy.tsf.account.acl.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import com.techsophy.tsf.account.acl.AclContextType;
import com.techsophy.tsf.account.acl.AclEntity;
import com.techsophy.tsf.account.acl.AclRule;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/** API projection of an ACL ({@code UC-ACL-01..03}); ids are serialized as JSON strings. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AclResponse(
        @JsonSerialize(using = ToStringSerializer.class) Long id,
        String name,
        String description,
        Map<String, AclContextType> allowedContextKeys,
        List<AclRule> read,
        List<AclRule> update,
        List<AclRule> delete,
        Long version,
        Instant createdAt,
        Instant updatedAt
) {

    public static AclResponse from(AclEntity e) {
        return new AclResponse(
                e.getId(), e.getName(), e.getDescription(),
                e.getAllowedContextKeys(), e.getReadPermissions(), e.getUpdatePermissions(),
                e.getDeletePermissions(), e.getOptLockVersion(), e.getCreatedAt(), e.getUpdatedAt());
    }
}
