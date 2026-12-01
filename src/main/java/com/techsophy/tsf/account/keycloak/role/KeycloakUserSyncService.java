package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserGroupsRequest;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserRolesRequest;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserPersistenceService;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.dto.UserResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Orchestrates governed user role assignment ({@code UC-KC-03}) and ancestor-checked user group
 * assignment ({@code UC-KC-04}), performing all Keycloak inspections outside PostgreSQL
 * transactions and dispatching coalesced reconciliation asynchronously post-commit.
 */
@Slf4j
@Service
public class KeycloakUserSyncService {

    private static final int POST_MUTATION_DISPATCH_ITERATIONS = 3;

    private final UserRepository userRepository;
    private final KeycloakUserSyncPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final OutboxService outboxService;

    public KeycloakUserSyncService(
            UserRepository userRepository,
            KeycloakUserSyncPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.outboxService = outboxService;
    }

    public UserResponse updateUserRoles(Long id, UpdateUserRolesRequest request, CallerPrincipal caller) {
        List<String> normalizedRoles = UserPersistenceService.normalizeStringList(request.roles(), "roles");
        UserEntity snapshot = loadUserOrThrow(id);
        KeycloakUserSyncPersistenceService.assertNotSystemUser(snapshot);
        roleGovernancePolicy.assertNotSelfAction(caller.subject(), snapshot.getKeycloakSub(), "update roles for");

        Set<String> targetRoles = collectTargetRolesWithLiveKeycloak(caller.tenantRealm(), snapshot);
        roleGovernancePolicy.assertCanManageTargetUser(caller.tenantRealm(), caller.directRoles(), targetRoles);

        Set<String> missingRoles = keycloakUserSyncClient.findMissingRoleNames(caller.tenantRealm(), normalizedRoles);
        if (!missingRoles.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Unknown Keycloak roles: " + ProblemDetailFactory.sanitizeForLog(String.join(", ", missingRoles))
            );
        }

        roleGovernancePolicy.assertCanAssignRoles(
                caller.tenantRealm(), caller.directRoles(), targetRoles, normalizedRoles);

        UserResponse updated = persistenceService.updateUserRolesTx(id, request.version(), normalizedRoles, caller);
        dispatchOutboxSafely(caller.tenantRealm());
        return updated;
    }

    public UserResponse updateUserGroups(Long id, UpdateUserGroupsRequest request, CallerPrincipal caller) {
        List<String> normalizedGroups = UserPersistenceService.normalizeStringList(request.groups(), "groups");
        UserEntity snapshot = loadUserOrThrow(id);
        KeycloakUserSyncPersistenceService.assertNotSystemUser(snapshot);
        roleGovernancePolicy.assertNotSelfAction(caller.subject(), snapshot.getKeycloakSub(), "update groups for");

        Set<String> targetRoles = collectTargetRolesWithLiveKeycloak(caller.tenantRealm(), snapshot);
        roleGovernancePolicy.assertCanManageTargetUser(caller.tenantRealm(), caller.directRoles(), targetRoles);

        Set<String> currentGroupIds = collectCurrentGroupIds(caller.tenantRealm(), snapshot);
        Set<String> requestedGroupIds = new LinkedHashSet<>(normalizedGroups);

        Set<String> addedGroupEffectiveRoles = collectGroupEffectiveRoles(
                caller.tenantRealm(), difference(requestedGroupIds, currentGroupIds));
        Set<String> removedGroupEffectiveRoles = collectGroupEffectiveRoles(
                caller.tenantRealm(), difference(currentGroupIds, requestedGroupIds));

        roleGovernancePolicy.assertCanAssignGroups(
                caller.tenantRealm(),
                caller.directRoles(),
                targetRoles,
                addedGroupEffectiveRoles,
                removedGroupEffectiveRoles
        );

        UserResponse updated = persistenceService.updateUserGroupsTx(id, request.version(), normalizedGroups, caller);
        dispatchOutboxSafely(caller.tenantRealm());
        return updated;
    }

    private UserEntity loadUserOrThrow(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + id + "' was not found."
                ));
    }

    private Set<String> collectTargetRolesWithLiveKeycloak(String tenantRealm, UserEntity target) {
        Set<String> merged = new LinkedHashSet<>();
        if (target.getDesiredRoles() != null) {
            merged.addAll(target.getDesiredRoles());
        }
        if (target.getKeycloakSub() != null && !target.getKeycloakSub().isBlank()) {
            Set<String> liveRoles = keycloakUserSyncClient.fetchUserEffectiveRoles(
                    tenantRealm, target.getKeycloakSub());
            if (liveRoles != null) {
                merged.addAll(liveRoles);
            }
        }
        return merged;
    }

    private Set<String> collectCurrentGroupIds(String tenantRealm, UserEntity target) {
        Set<String> current = new LinkedHashSet<>();
        if (target.getDesiredGroups() != null) {
            for (String groupId : target.getDesiredGroups()) {
                if (groupId != null && !groupId.isBlank()) {
                    current.add(groupId.trim());
                }
            }
        }
        if (target.getKeycloakSub() != null && !target.getKeycloakSub().isBlank()) {
            Set<String> liveGroups = keycloakUserSyncClient.fetchUserGroupIds(
                    tenantRealm, target.getKeycloakSub());
            if (liveGroups != null) {
                current.addAll(liveGroups);
            }
        }
        return current;
    }

    private Set<String> collectGroupEffectiveRoles(String tenantRealm, Set<String> groupIds) {
        if (groupIds.isEmpty()) {
            return Set.of();
        }
        Set<String> effectiveRoles = new LinkedHashSet<>();
        for (String groupId : groupIds) {
            KeycloakGroupInspection inspection = keycloakUserSyncClient.inspectGroupWithAncestors(tenantRealm, groupId);
            if (inspection != null && inspection.effectiveExpandedRoles() != null) {
                effectiveRoles.addAll(inspection.effectiveExpandedRoles());
            }
        }
        return effectiveRoles;
    }

    private static Set<String> difference(Set<String> left, Set<String> right) {
        Set<String> diff = new LinkedHashSet<>();
        for (String item : left) {
            if (!right.contains(item)) {
                diff.add(item);
            }
        }
        return diff;
    }

    private void dispatchOutboxSafely(String tenantRealm) {
        if (tenantRealm == null || tenantRealm.isBlank() || "public".equals(tenantRealm)) {
            return;
        }
        try {
            outboxService.dispatchPendingBatchAsync(tenantRealm, POST_MUTATION_DISPATCH_ITERATIONS);
        } catch (RuntimeException ex) {
            log.warn("Post-commit async outbox dispatch deferred for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }
}
