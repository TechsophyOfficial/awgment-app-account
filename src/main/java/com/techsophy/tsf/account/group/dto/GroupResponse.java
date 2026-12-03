package com.techsophy.tsf.account.group.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupOrigin;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.user.SyncStatus;

import java.time.Instant;
import java.util.Collection;
import java.util.List;

/**
 * API response projection for unified enterprise groups ({@code UC-GRP-01..05}).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record GroupResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long id,
        String name,
        String description,
        String groupId,
        GroupOrigin origin,
        boolean protectedGroup,
        GroupStatus status,
        List<String> desiredRoles,
        List<String> liveRoles,
        SyncStatus syncStatus,
        Long version,
        Instant createdAt,
        Instant updatedAt
) {

    public GroupResponse {
        desiredRoles = desiredRoles == null ? null : List.copyOf(desiredRoles);
        liveRoles = liveRoles == null ? null : List.copyOf(liveRoles);
    }

    public static GroupResponse from(GroupEntity entity) {
        return from(entity, null);
    }

    public static GroupResponse from(GroupEntity entity, Collection<String> liveRoles) {
        return new GroupResponse(
                entity.getId(),
                entity.getName(),
                entity.getDescription(),
                entity.getGroupId(),
                entity.getOrigin(),
                entity.isProtectedGroup(),
                entity.getStatus(),
                entity.getDesiredRoles(),
                liveRoles == null ? null : List.copyOf(liveRoles),
                entity.getSyncStatus(),
                entity.getOptLockVersion(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }
}
