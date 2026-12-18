package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.governance.RoleCompositeExpander;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Outbox and governance adapter boundary for Keycloak 26 user reconciliation,
 * bounded synchronous session revocation, composite role expansion, and action emails.
 */
public interface KeycloakUserSyncClient extends RoleCompositeExpander {

    ReconcileResult reconcileUser(String realm, UserReconcilePayload payload);

    /**
     * Deletes the Keycloak user. Succeeds when the user is already gone. Used by the right-to-erasure flow.
     *
     * @throws com.techsophy.tsf.account.error.ApiException with UPSTREAM_IDENTITY_PROVIDER_ERROR if Keycloak fails
     */
    default void deleteUser(String realm, String keycloakSub) {
        // No silent default: a client that cannot delete must not let an erasure look complete.
        throw new UnsupportedOperationException("deleteUser is not supported by this client");
    }

    boolean revokeUserSynchronously(String realm, String keycloakSub, long syncVersion, String statusName);

    default RevocationAttemptOutcome revokeUserSynchronouslyWithOutcome(
            String realm, String keycloakSub, long syncVersion, String statusName) {
        return revokeUserSynchronously(realm, keycloakSub, syncVersion, statusName)
                ? RevocationAttemptOutcome.REVOKED
                : RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
    }

    @Override
    Set<String> expandCompositeClosure(String tenantRealm, Collection<String> directRoles);

    Set<String> fetchUserEffectiveRoles(String tenantRealm, String keycloakSub);

    default Set<String> fetchUserDirectRoles(String tenantRealm, String keycloakSub) {
        return Set.of();
    }

    void sendActionEmail(String realm, String keycloakSub, List<String> actions, int lifespanSeconds);

    List<KeycloakRoleSummary> listManageableRoles(String tenantRealm);

    KeycloakRoleSummary createClientRole(String tenantRealm, String clientName, String roleName, String description);

    Set<String> findMissingRoleNames(String tenantRealm, Collection<String> roleNames);

    KeycloakGroupInspection inspectGroupWithAncestors(String tenantRealm, String groupId);

    default Map<String, KeycloakGroupInspection> inspectGroupsWithAncestors(
            String tenantRealm, Collection<String> groupIds) {
        if (groupIds == null || groupIds.isEmpty()) {
            return Map.of();
        }
        Map<String, KeycloakGroupInspection> inspections = new LinkedHashMap<>();
        for (String groupId : groupIds) {
            if (groupId != null && !groupId.isBlank()) {
                String trimmed = groupId.trim();
                inspections.putIfAbsent(trimmed, inspectGroupWithAncestors(tenantRealm, trimmed));
            }
        }
        return inspections;
    }

    default RoleValidationAndClosures validateAndExpandRoles(
            String tenantRealm, Collection<String> rolesToValidate, Collection<String> rolesToExpand) {
        return new RoleValidationAndClosures(
                findMissingRoleNames(tenantRealm, rolesToValidate),
                expandCompositeClosures(tenantRealm, rolesToExpand)
        );
    }

    Set<String> fetchUserGroupIds(String tenantRealm, String keycloakSub);

    /** True when the realm already has an account with this user name or email. */
    /** Effective roles of the trusted client only, and nothing if the account is disabled or gone. */
    default Set<String> fetchEnabledUserClientRoles(String tenantRealm, String keycloakSub) {
        return Set.of();
    }

    default boolean accountExists(String tenantRealm, String userName, String emailId) {
        return false;
    }

    /**
     * Creates all users in one all-or-nothing partial import and returns Keycloak ids keyed by awgment user id.
     * An empty map means nothing was imported.
     */
    default Map<Long, String> importUsers(String tenantRealm, List<UserReconcilePayload> payloads) {
        return Map.of();
    }
}
