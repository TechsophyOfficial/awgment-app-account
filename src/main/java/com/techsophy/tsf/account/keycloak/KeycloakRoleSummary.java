package com.techsophy.tsf.account.keycloak;

/**
 * Raw role metadata retrieved from Keycloak 26 before governance tier annotation.
 */
public record KeycloakRoleSummary(
        String id,
        String name,
        String description,
        KeycloakRoleScope scope,
        String clientName,
        boolean composite
) {
}
