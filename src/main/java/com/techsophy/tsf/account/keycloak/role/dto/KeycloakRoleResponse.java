package com.techsophy.tsf.account.keycloak.role.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;

/**
 * Governed Keycloak role projection annotated with effective {@code RoleTier} and caller assignability ({@code UC-KC-01/02}).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record KeycloakRoleResponse(
        String id,
        String name,
        String description,
        KeycloakRoleScope scope,
        String clientName,
        boolean composite,
        int tier,
        boolean assignableByCaller
) {
}
