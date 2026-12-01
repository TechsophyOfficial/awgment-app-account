package com.techsophy.tsf.account.keycloak;

import java.util.Map;
import java.util.Set;

/**
 * Single-sweep result combining missing-role validation and precomputed composite closures
 * for governed user role assignment.
 */
public record RoleValidationAndClosures(
        Set<String> missingRoleNames,
        Map<String, Set<String>> compositeClosures
) {
    public RoleValidationAndClosures {
        missingRoleNames = missingRoleNames == null ? Set.of() : Set.copyOf(missingRoleNames);
        compositeClosures = compositeClosures == null ? Map.of() : Map.copyOf(compositeClosures);
    }
}
