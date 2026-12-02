package com.techsophy.tsf.account.keycloak;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Bidirectional governance inspection snapshot for a Keycloak 26 group, capturing subgroup presence,
 * separated direct vs. ancestor effective role closures, traversed group IDs, and all members
 * (across target and descendant subgroups) with their effective Keycloak roles.
 */
public record KeycloakGroupGovernanceSnapshot(
        String keycloakGroupId,
        String name,
        String path,
        boolean hasSubgroups,
        boolean protectedAttribute,
        Set<String> directRoles,
        Set<String> directEffectiveRoles,
        Set<String> ancestorEffectiveRoles,
        Set<String> effectiveRoles,
        Set<String> traversedGroupIds,
        Set<String> memberKeycloakSubs,
        Map<String, Set<String>> memberEffectiveRoles
) {

    public KeycloakGroupGovernanceSnapshot {
        directRoles = directRoles == null ? Set.of() : Set.copyOf(directRoles);
        directEffectiveRoles = directEffectiveRoles == null ? Set.of() : Set.copyOf(directEffectiveRoles);
        ancestorEffectiveRoles = ancestorEffectiveRoles == null ? Set.of() : Set.copyOf(ancestorEffectiveRoles);
        effectiveRoles = effectiveRoles == null ? Set.of() : Set.copyOf(effectiveRoles);
        traversedGroupIds = traversedGroupIds == null ? Set.of() : Set.copyOf(traversedGroupIds);
        memberKeycloakSubs = memberKeycloakSubs == null ? Set.of() : Set.copyOf(memberKeycloakSubs);
        if (memberEffectiveRoles == null || memberEffectiveRoles.isEmpty()) {
            memberEffectiveRoles = Map.of();
        } else {
            Map<String, Set<String>> copy = new LinkedHashMap<>(memberEffectiveRoles.size());
            memberEffectiveRoles.forEach((sub, roles) ->
                    copy.put(sub, roles == null ? Set.of() : Set.copyOf(roles)));
            memberEffectiveRoles = Map.copyOf(copy);
        }
    }

    public KeycloakGroupGovernanceSnapshot(
            String keycloakGroupId,
            String name,
            String path,
            boolean hasSubgroups,
            boolean protectedAttribute,
            Set<String> directRoles,
            Set<String> effectiveRoles,
            Set<String> memberKeycloakSubs,
            Map<String, Set<String>> memberEffectiveRoles) {
        this(
                keycloakGroupId,
                name,
                path,
                hasSubgroups,
                protectedAttribute,
                directRoles,
                effectiveRoles,
                Set.of(),
                effectiveRoles,
                (keycloakGroupId != null && !keycloakGroupId.isBlank())
                        ? Set.of(keycloakGroupId.trim())
                        : Set.of(),
                memberKeycloakSubs,
                memberEffectiveRoles
        );
    }
}
