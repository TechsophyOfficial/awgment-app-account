package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupStatus;

import java.util.List;
import java.util.Objects;

/**
 * Immutable desired-state payload passed from the coalesced outbox worker to Keycloak 26 for group reconciliation.
 */
public record GroupReconcilePayload(
        long groupId,
        String keycloakGroupId,
        String name,
        String description,
        boolean protectedGroup,
        GroupStatus status,
        List<String> desiredRoles,
        long syncVersion
) {

    public GroupReconcilePayload {
        desiredRoles = desiredRoles == null ? null : List.copyOf(desiredRoles);
    }

    public static GroupReconcilePayload from(GroupEntity group) {
        Objects.requireNonNull(group, "group must not be null");
        return new GroupReconcilePayload(
                group.getId(),
                group.getGroupId(),
                group.getName(),
                group.getDescription(),
                group.isProtectedGroup(),
                group.getStatus(),
                group.getDesiredRoles(),
                group.getSyncVersion() != null ? group.getSyncVersion() : 1L
        );
    }
}
