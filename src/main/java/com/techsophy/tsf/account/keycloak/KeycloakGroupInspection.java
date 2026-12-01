package com.techsophy.tsf.account.keycloak;

import java.util.List;
import java.util.Set;

/**
 * Ancestor-chain and recursive composite-role inspection result for a Keycloak 26 group.
 */
public record KeycloakGroupInspection(
        String groupId,
        String name,
        String path,
        List<String> ancestorIds,
        Set<String> directAndInheritedRoles,
        Set<String> effectiveExpandedRoles
) {

    public KeycloakGroupInspection {
        ancestorIds = ancestorIds == null ? List.of() : List.copyOf(ancestorIds);
        directAndInheritedRoles = directAndInheritedRoles == null ? Set.of() : Set.copyOf(directAndInheritedRoles);
        effectiveExpandedRoles = effectiveExpandedRoles == null ? Set.of() : Set.copyOf(effectiveExpandedRoles);
    }
}
