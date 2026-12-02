package com.techsophy.tsf.account.keycloak;

import java.util.List;
import java.util.Set;

/**
 * Summary of a Keycloak 26 realm group discovered during {@code POST /accounts/v2/groups/sync}.
 */
public record KeycloakRealmGroupSummary(
        String keycloakGroupId,
        String name,
        String path,
        boolean protectedAttribute,
        List<String> directRoles,
        Set<String> effectiveRoles
) {

    public KeycloakRealmGroupSummary {
        directRoles = directRoles == null ? List.of() : List.copyOf(directRoles);
        effectiveRoles = effectiveRoles == null ? Set.of() : Set.copyOf(effectiveRoles);
    }
}
