package com.techsophy.tsf.account.keycloak;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Bidirectional governance inspection snapshot for a Keycloak 26 group, capturing subgroup presence,
 * ancestor + direct + recursive composite role closures, and all members (across target and
 * descendant subgroups) with their effective Keycloak roles.
 */
public record KeycloakGroupGovernanceSnapshot(
        String keycloakGroupId,
        String name,
        String path,
        boolean hasSubgroups,
        boolean protectedAttribute,
        Set<String> directRoles,
        Set<String> effectiveRoles,
        Set<String> memberKeycloakSubs,
        Map<String, Set<String>> memberEffectiveRoles
) {

    public KeycloakGroupGovernanceSnapshot {
        directRoles = directRoles == null ? Set.of() : Set.copyOf(directRoles);
        effectiveRoles = effectiveRoles == null ? Set.of() : Set.copyOf(effectiveRoles);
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
}
