package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Objects;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Governs the groups and roles given to a user who is being created or approved. */
@Component
public class NewUserGroupGuard {

    private final GroupRepository groups;
    private final KeycloakUserSyncClient keycloak;
    private final RoleGovernancePolicy policy;

    public NewUserGroupGuard(GroupRepository groups, KeycloakUserSyncClient keycloak, RoleGovernancePolicy policy) {
        this.groups = groups;
        this.keycloak = keycloak;
        this.policy = policy;
    }

    /**
     * Refuses role names that do not exist in the tenant's Keycloak realm. Without this a typo is stored as a
     * desired role, the user is reported as synced, and they silently have no access.
     * Calls Keycloak, so use outside a transaction.
     */
    public void requireRolesExist(String tenantRealm, List<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return;
        }
        Set<String> missing = keycloak.findMissingRoleNames(tenantRealm, roles);
        if (missing != null && !missing.isEmpty()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED,
                    "Unknown Keycloak roles: " + ProblemDetailFactory.sanitizeForLog(String.join(", ", missing)));
        }
    }

    /**
     * Resolves group ids (Awgment or Keycloak) to Keycloak ids and checks the caller may grant everything those
     * groups carry, including inherited and composite roles. Calls Keycloak, so use outside a transaction.
     *
     * @param standardRolesOnly true for approvals, where only Tier 3 access may be granted
     */
    public List<String> authorize(List<String> requested, CallerPrincipal caller, boolean standardRolesOnly) {
        if (requested == null || requested.isEmpty()) {
            return requested;
        }
        List<Long> ids = requested.stream()
                .map(KeycloakUserSyncService::tryParsePositiveLong)
                .filter(Objects::nonNull)
                .toList();
        Map<String, GroupEntity> byId = new HashMap<>();
        if (!ids.isEmpty()) {
            groups.findAllById(ids).forEach(g -> byId.put(String.valueOf(g.getId()), g));
        }
        List<String> others = requested.stream().filter(raw -> !byId.containsKey(raw)).toList();
        Map<String, GroupEntity> byKeycloakId = new HashMap<>();
        if (!others.isEmpty()) {
            groups.findByGroupIdIn(others).forEach(g -> byKeycloakId.put(g.getGroupId(), g));
        }
        Set<String> resolved = new LinkedHashSet<>();
        for (String raw : requested) {
            GroupEntity group = byId.getOrDefault(raw, byKeycloakId.get(raw));
            if (group == null) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED,
                        "Unknown group: " + ProblemDetailFactory.sanitizeForLog(raw));
            }
            if (group.getStatus() != GroupStatus.ACTIVE || group.getGroupId() == null || group.getGroupId().isBlank()) {
                throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION,
                        "Group '" + ProblemDetailFactory.sanitizeForLog(raw) + "' is deleted or not yet synced.");
            }
            resolved.add(group.getGroupId());
        }
        Map<String, KeycloakGroupInspection> inspected;
        try {
            inspected = keycloak.inspectGroupsWithAncestors(caller.tenantRealm(), resolved);
        } catch (ApiException ex) {
            if (ex.errorCode() != ApiErrorCode.RESOURCE_NOT_FOUND) {
                throw ex;
            }
            // A group deleted in Keycloak but still listed here. 404 on a create or approve would read as a missing
            // endpoint, so report it as bad input and say how to refresh the list.
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED,
                    "A requested group (or one of its parent groups) no longer exists in Keycloak. Import groups from Keycloak and choose again.");
        }
        Set<String> granted = new LinkedHashSet<>();
        for (String groupId : resolved) {
            KeycloakGroupInspection inspection = inspected.get(groupId);
            if (inspection == null) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "A requested group does not exist in Keycloak.");
            }
            granted.addAll(inspection.effectiveExpandedRoles());
        }
        policy.assertCanAssignGroups(caller.tenantRealm(), caller.directRoles(), List.of(), granted, List.of());
        if (standardRolesOnly) {
            policy.assertStrictlyTier3Roles(caller.tenantRealm(), granted);
        }
        return List.copyOf(resolved);
    }

    /** Inside the write transaction: holds the groups so they cannot be deleted before the user is saved. */
    public void lockActive(List<String> groupIds) {
        if (groupIds == null || groupIds.isEmpty()) {
            return;
        }
        List<GroupEntity> locked = groups.findByGroupIdInForShare(groupIds);
        if (locked.size() != groupIds.size() || locked.stream().anyMatch(g -> g.getStatus() != GroupStatus.ACTIVE)) {
            throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION, "A requested group was deleted.");
        }
    }
}
