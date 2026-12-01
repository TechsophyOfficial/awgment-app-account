package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.governance.TargetUserGovernanceResolver;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RoleValidationAndClosures;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserGroupsRequest;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserRolesRequest;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserEntityGuards;
import com.techsophy.tsf.account.user.UserPersistenceService;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Orchestrates governed user role assignment ({@code UC-KC-03}) and ancestor-checked user group
 * assignment ({@code UC-KC-04}), performing all Keycloak inspections outside PostgreSQL
 * transactions and dispatching coalesced reconciliation asynchronously post-commit.
 */
@Service
public class KeycloakUserSyncService {

    private static final int POST_MUTATION_DISPATCH_ITERATIONS = 3;

    private final UserRepository userRepository;
    private final KeycloakUserSyncPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final OutboxService outboxService;
    private final TargetUserGovernanceResolver targetUserGovernanceResolver;

    public KeycloakUserSyncService(
            UserRepository userRepository,
            KeycloakUserSyncPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this(
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                keycloakUserSyncClient,
                outboxService,
                new TargetUserGovernanceResolver(keycloakUserSyncClient)
        );
    }

    @Autowired
    public KeycloakUserSyncService(
            UserRepository userRepository,
            KeycloakUserSyncPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService,
            TargetUserGovernanceResolver targetUserGovernanceResolver) {
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.outboxService = outboxService;
        this.targetUserGovernanceResolver = targetUserGovernanceResolver;
    }

    public UserResponse updateUserRoles(Long id, UpdateUserRolesRequest request, CallerPrincipal caller) {
        String callerSub = requireAuthenticatedSubject(caller);
        List<String> normalizedRoles = UserPersistenceService.normalizeStringList(request.roles(), "roles");
        UserEntity snapshot = loadAndVerifyMutableTarget(id, request.version(), callerSub, "update roles for");

        Set<String> targetEffectiveRoles = targetUserGovernanceResolver.resolveTargetEffectiveRoles(
                caller.tenantRealm(), snapshot);
        Collection<String> targetCurrentDirectRoles = resolveTargetCurrentDirectRoles(
                caller.tenantRealm(), snapshot);

        Set<String> allRolesToExpand = unionNonBlank(
                caller.directRoles(), targetEffectiveRoles, targetCurrentDirectRoles, normalizedRoles);
        RoleValidationAndClosures validationAndClosures = keycloakUserSyncClient.validateAndExpandRoles(
                caller.tenantRealm(), normalizedRoles, allRolesToExpand);

        Set<String> missingRoles;
        RoleGovernancePolicy scopedPolicy;
        if (validationAndClosures != null) {
            missingRoles = validationAndClosures.missingRoleNames();
            scopedPolicy = roleGovernancePolicy.withPrecomputedClosures(validationAndClosures.compositeClosures());
        } else {
            missingRoles = keycloakUserSyncClient.findMissingRoleNames(caller.tenantRealm(), normalizedRoles);
            scopedPolicy = roleGovernancePolicy;
        }
        if (missingRoles != null && !missingRoles.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Unknown Keycloak roles: " + ProblemDetailFactory.sanitizeForLog(String.join(", ", missingRoles))
            );
        }

        scopedPolicy.assertCanManageTargetUser(caller.tenantRealm(), caller.directRoles(), targetEffectiveRoles);
        scopedPolicy.assertCanAssignRoles(
                caller.tenantRealm(), caller.directRoles(), targetCurrentDirectRoles, normalizedRoles);

        UserResponse updated = persistenceService.updateUserRolesTx(id, request.version(), normalizedRoles, caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return updated;
    }

    public UserResponse updateUserGroups(Long id, UpdateUserGroupsRequest request, CallerPrincipal caller) {
        String callerSub = requireAuthenticatedSubject(caller);
        List<String> normalizedGroups = UserPersistenceService.normalizeStringList(request.groups(), "groups");
        UserEntity snapshot = loadAndVerifyMutableTarget(id, request.version(), callerSub, "update groups for");

        TargetUserGovernanceResolver.TargetGovernanceResolution targetResolution =
                targetUserGovernanceResolver.resolveTargetGovernance(caller.tenantRealm(), snapshot);
        Set<String> targetEffectiveRoles = targetResolution.effectiveRoles();
        Set<String> currentGroupIds = collectCurrentGroupIds(caller.tenantRealm(), snapshot);
        Set<String> requestedGroupIds = new LinkedHashSet<>(normalizedGroups);

        Set<String> addedGroupIds = difference(requestedGroupIds, currentGroupIds);
        Set<String> removedGroupIds = difference(currentGroupIds, requestedGroupIds);
        Map<String, KeycloakGroupInspection> groupInspections = inspectGroupsInBatch(
                caller.tenantRealm(), addedGroupIds, removedGroupIds, targetResolution.inspectedDesiredGroups());

        Set<String> addedGroupEffectiveRoles = extractEffectiveRoles(addedGroupIds, groupInspections);
        Set<String> removedGroupEffectiveRoles = extractEffectiveRoles(removedGroupIds, groupInspections);

        Set<String> rolesToExpand = unionNonBlank(caller.directRoles(), targetEffectiveRoles, List.of(), List.of());
        Map<String, Set<String>> closures = roleGovernancePolicy.expandEffectiveRolesBatch(
                caller.tenantRealm(), rolesToExpand);
        RoleGovernancePolicy scopedPolicy = roleGovernancePolicy.withPrecomputedClosures(closures);

        scopedPolicy.assertCanManageTargetUser(caller.tenantRealm(), caller.directRoles(), targetEffectiveRoles);
        scopedPolicy.assertCanAssignGroups(
                caller.tenantRealm(),
                caller.directRoles(),
                targetEffectiveRoles,
                addedGroupEffectiveRoles,
                removedGroupEffectiveRoles
        );

        UserResponse updated = persistenceService.updateUserGroupsTx(id, request.version(), normalizedGroups, caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return updated;
    }

    private UserEntity loadAndVerifyMutableTarget(
            Long id, Long expectedVersion, String callerSub, String actionDescription) {
        UserEntity snapshot = userRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + id + "' was not found."
                ));
        UserEntityGuards.assertNotSystemUser(snapshot, "The seeded system user cannot be modified.");
        roleGovernancePolicy.assertNotSelfAction(callerSub, snapshot.getKeycloakSub(), actionDescription);
        if (!Objects.equals(expectedVersion, snapshot.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        return snapshot;
    }

    private Collection<String> resolveTargetCurrentDirectRoles(String tenantRealm, UserEntity snapshot) {
        if (snapshot.getDesiredRoles() != null) {
            return snapshot.getDesiredRoles();
        }
        if (snapshot.getKeycloakSub() != null && !snapshot.getKeycloakSub().isBlank()) {
            Set<String> directRoles = keycloakUserSyncClient.fetchUserDirectRoles(
                    tenantRealm, snapshot.getKeycloakSub());
            return directRoles != null ? directRoles : List.of();
        }
        return List.of();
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

    private Map<String, KeycloakGroupInspection> inspectGroupsInBatch(
            String tenantRealm,
            Set<String> addedGroupIds,
            Set<String> removedGroupIds,
            Map<String, KeycloakGroupInspection> preInspected) {
        Map<String, KeycloakGroupInspection> resolved = new LinkedHashMap<>();
        if (preInspected != null && !preInspected.isEmpty()) {
            resolved.putAll(preInspected);
        }
        Set<String> remaining = new LinkedHashSet<>();
        for (String groupId : addedGroupIds) {
            if (!resolved.containsKey(groupId)) {
                remaining.add(groupId);
            }
        }
        for (String groupId : removedGroupIds) {
            if (!resolved.containsKey(groupId)) {
                remaining.add(groupId);
            }
        }
        if (remaining.isEmpty()) {
            return resolved;
        }
        Map<String, KeycloakGroupInspection> batched = keycloakUserSyncClient.inspectGroupsWithAncestors(
                tenantRealm, remaining);
        if (batched != null && !batched.isEmpty()) {
            resolved.putAll(batched);
            return resolved;
        }
        for (String groupId : remaining) {
            KeycloakGroupInspection inspection = keycloakUserSyncClient.inspectGroupWithAncestors(tenantRealm, groupId);
            if (inspection != null) {
                resolved.put(groupId, inspection);
            }
        }
        return resolved;
    }

    private static Set<String> extractEffectiveRoles(
            Set<String> groupIds, Map<String, KeycloakGroupInspection> inspections) {
        if (groupIds.isEmpty()) {
            return Set.of();
        }
        Set<String> effectiveRoles = new LinkedHashSet<>();
        for (String groupId : groupIds) {
            KeycloakGroupInspection inspection = inspections.get(groupId);
            if (inspection != null && inspection.effectiveExpandedRoles() != null) {
                effectiveRoles.addAll(inspection.effectiveExpandedRoles());
            }
        }
        return effectiveRoles;
    }

    private static Set<String> unionNonBlank(
            Collection<String> first,
            Collection<String> second,
            Collection<String> third,
            Collection<String> fourth) {
        Set<String> merged = new LinkedHashSet<>();
        addNonBlank(first, merged);
        addNonBlank(second, merged);
        addNonBlank(third, merged);
        addNonBlank(fourth, merged);
        return merged;
    }

    private static void addNonBlank(Collection<String> source, Set<String> target) {
        if (source == null) {
            return;
        }
        for (String item : source) {
            if (item != null && !item.isBlank()) {
                target.add(item.trim());
            }
        }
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

    private static String requireAuthenticatedSubject(CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        return caller.subject().trim();
    }
}
