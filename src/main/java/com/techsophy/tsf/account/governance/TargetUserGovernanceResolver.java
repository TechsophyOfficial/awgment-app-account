package com.techsophy.tsf.account.governance;

import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.user.UserEntity;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Resolves a target user's full effective governance roles across {@code tp_user.desired_roles},
 * {@code tp_user.desired_groups} (via batched ancestor-chain + composite inspection), and live
 * Keycloak effective role mappings (direct + group-inherited + composites).
 */
@Component
public class TargetUserGovernanceResolver {

    private final KeycloakUserSyncClient keycloakUserSyncClient;

    public TargetUserGovernanceResolver(KeycloakUserSyncClient keycloakUserSyncClient) {
        this.keycloakUserSyncClient = Objects.requireNonNull(
                keycloakUserSyncClient, "keycloakUserSyncClient must not be null");
    }

    public Set<String> resolveTargetEffectiveRoles(String tenantRealm, UserEntity target) {
        return resolveTargetGovernance(tenantRealm, target).effectiveRoles();
    }

    public TargetGovernanceResolution resolveTargetGovernance(String tenantRealm, UserEntity target) {
        if (target == null) {
            return new TargetGovernanceResolution(Set.of(), Map.of());
        }
        Set<String> merged = new LinkedHashSet<>();
        if (target.getDesiredRoles() != null) {
            for (String role : target.getDesiredRoles()) {
                if (role != null && !role.isBlank()) {
                    merged.add(role.trim());
                }
            }
        }
        Map<String, KeycloakGroupInspection> inspectedDesiredGroups = Map.of();
        if (target.getDesiredGroups() != null && !target.getDesiredGroups().isEmpty()) {
            Set<String> groupIds = new LinkedHashSet<>();
            for (String groupId : target.getDesiredGroups()) {
                if (groupId != null && !groupId.isBlank()) {
                    groupIds.add(groupId.trim());
                }
            }
            if (!groupIds.isEmpty()) {
                Map<String, KeycloakGroupInspection> inspections =
                        keycloakUserSyncClient.inspectGroupsWithAncestors(tenantRealm, groupIds);
                if (inspections != null && !inspections.isEmpty()) {
                    inspectedDesiredGroups = inspections;
                    for (KeycloakGroupInspection inspection : inspections.values()) {
                        if (inspection != null && inspection.effectiveExpandedRoles() != null) {
                            merged.addAll(inspection.effectiveExpandedRoles());
                        }
                    }
                } else {
                    Map<String, KeycloakGroupInspection> fallback = new java.util.LinkedHashMap<>(groupIds.size());
                    for (String groupId : groupIds) {
                        KeycloakGroupInspection inspection =
                                keycloakUserSyncClient.inspectGroupWithAncestors(tenantRealm, groupId);
                        if (inspection != null) {
                            fallback.put(groupId, inspection);
                            if (inspection.effectiveExpandedRoles() != null) {
                                merged.addAll(inspection.effectiveExpandedRoles());
                            }
                        }
                    }
                    inspectedDesiredGroups = Map.copyOf(fallback);
                }
            }
        }
        if (target.getKeycloakSub() != null && !target.getKeycloakSub().isBlank()) {
            Set<String> liveRoles = keycloakUserSyncClient.fetchUserEffectiveRoles(
                    tenantRealm, target.getKeycloakSub());
            if (liveRoles != null) {
                merged.addAll(liveRoles);
            }
        }
        return new TargetGovernanceResolution(Set.copyOf(merged), inspectedDesiredGroups);
    }

    public record TargetGovernanceResolution(
            Set<String> effectiveRoles,
            Map<String, KeycloakGroupInspection> inspectedDesiredGroups
    ) {
    }
}
