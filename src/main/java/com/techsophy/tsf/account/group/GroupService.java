package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.governance.RoleTier;
import com.techsophy.tsf.account.group.dto.CreateGroupRequest;
import com.techsophy.tsf.account.group.dto.GroupResponse;
import com.techsophy.tsf.account.group.dto.GroupSyncResponse;
import com.techsophy.tsf.account.group.dto.UpdateGroupRequest;
import com.techsophy.tsf.account.group.dto.UpdateGroupRolesRequest;
import com.techsophy.tsf.account.keycloak.KeycloakGroupGovernanceSnapshot;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.KeycloakRealmGroupSummary;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RoleValidationAndClosures;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserPersistenceService;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Orchestrates unified enterprise group CRUD, bidirectional governance, tombstoned delete + user scrubbing,
 * and Keycloak realm group synchronization ({@code UC-GRP-01..06}), keeping all Keycloak REST calls
 * strictly outside PostgreSQL transactions.
 */
@Service
public class GroupService {

    private static final int DELETE_ATTEMPTS = 3;

    private static final int MAX_PAGE_SIZE = 200;
    private static final int MAX_IDS_FILTER = 100;
    private static final int POST_MUTATION_DISPATCH_ITERATIONS = 3;
    private static final Set<String> ALLOWED_SORT_PROPERTIES = Set.of(
            "id",
            "name",
            "origin",
            "protectedGroup",
            "syncStatus",
            "createdAt",
            "updatedAt"
    );

    private final GroupRepository groupRepository;
    private final UserRepository userRepository;
    private final GroupMembershipScrubStore groupMembershipScrubStore;
    private final GroupPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final KeycloakGroupSyncClient keycloakGroupSyncClient;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final OutboxService outboxService;

    @Autowired
    public GroupService(
            GroupRepository groupRepository,
            UserRepository userRepository,
            ObjectProvider<GroupMembershipScrubStore> groupMembershipScrubStoreProvider,
            GroupPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this(
                groupRepository,
                userRepository,
                groupMembershipScrubStoreProvider != null ? groupMembershipScrubStoreProvider.getIfAvailable() : null,
                persistenceService,
                roleGovernancePolicy,
                keycloakGroupSyncClient,
                keycloakUserSyncClient,
                outboxService
        );
    }

    public GroupService(
            GroupRepository groupRepository,
            UserRepository userRepository,
            GroupPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this(
                groupRepository,
                userRepository,
                (GroupMembershipScrubStore) null,
                persistenceService,
                roleGovernancePolicy,
                keycloakGroupSyncClient,
                keycloakUserSyncClient,
                outboxService
        );
    }

    GroupService(
            GroupRepository groupRepository,
            UserRepository userRepository,
            GroupMembershipScrubStore groupMembershipScrubStore,
            GroupPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this.groupRepository = groupRepository;
        this.userRepository = userRepository;
        this.groupMembershipScrubStore = groupMembershipScrubStore;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.keycloakGroupSyncClient = keycloakGroupSyncClient;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.outboxService = outboxService;
    }

    public GroupResponse createGroup(CreateGroupRequest request, CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        GroupResponse created = persistenceService.createGroupTx(request, caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return created;
    }

    public GroupResponse updateGroup(Long id, UpdateGroupRequest request, CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        GroupEntity snapshot = loadActiveGroupOrThrow(id);
        if (!Objects.equals(request.version(), snapshot.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }

        KeycloakGroupGovernanceSnapshot kcSnapshot = inspectKeycloakGovernanceIfBound(
                caller.tenantRealm(), snapshot);
        boolean effectiveProtected = isEffectivelyProtected(snapshot, kcSnapshot);
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(
                caller.tenantRealm(), snapshot, kcSnapshot);

        Set<String> rolesToExpand = collectRolesForBatchExpansion(
                caller.directRoles(), Set.of(), List.of(), memberEffectiveRoles);
        RoleGovernancePolicy scopedPolicy = withBatchClosures(caller.tenantRealm(), rolesToExpand);
        scopedPolicy.assertCanMutateGroupGovernance(
                caller.tenantRealm(),
                caller.directRoles(),
                effectiveProtected,
                memberEffectiveRoles
        );

        GroupResponse updated = persistenceService.updateGroupTx(id, request, snapshot.getGroupId(), caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return updated;
    }

    @Transactional(readOnly = true)
    public PageResponse<GroupResponse> listGroups(
            String q,
            List<Long> ids,
            GroupOrigin origin,
            int page,
            int size,
            String sort) {
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }
        if (ids != null && ids.size() > MAX_IDS_FILTER) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "ids filter must not exceed " + MAX_IDS_FILTER + " entries."
            );
        }
        Pageable pageable = PageRequest.of(page, size, parseSort(sort));
        Page<GroupEntity> entityPage = groupRepository.findAll(
                GroupSpecifications.buildSpecification(q, ids, origin),
                pageable
        );
        return PageResponse.from(entityPage.map(GroupResponse::from));
    }

    public GroupResponse getGroup(Long id, CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        GroupEntity group = loadActiveGroupOrThrow(id);
        List<String> liveRoles = List.of();
        if (group.getGroupId() != null && !group.getGroupId().isBlank()) {
            Set<String> fetched = keycloakGroupSyncClient.fetchGroupDirectRoles(
                    caller.tenantRealm(), group.getGroupId());
            if (fetched != null && !fetched.isEmpty()) {
                liveRoles = fetched.stream().sorted().toList();
            }
        }
        return GroupResponse.from(group, liveRoles);
    }

    public void deleteGroup(Long id, CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        // The group may change under us (for example the background sync finishing right after it was created, or
        // another delete winning). Each retry re-reads and re-checks everything, so a lost race ends in 404.
        for (int attempt = 1; ; attempt++) {
            try {
                deleteGroupOnce(id, caller);
                return;
            } catch (ApiException ex) {
                if (ex.errorCode() != ApiErrorCode.CONCURRENT_MODIFICATION || attempt >= DELETE_ATTEMPTS) {
                    throw ex;
                }
            } catch (ObjectOptimisticLockingFailureException ex) {
                if (attempt >= DELETE_ATTEMPTS) {
                    throw new ApiException(ApiErrorCode.CONCURRENT_MODIFICATION,
                            "Resource was modified concurrently. Please reload and retry.");
                }
            }
        }
    }

    private void deleteGroupOnce(Long id, CallerPrincipal caller) {
        String callerSub = requireAuthenticatedSubject(caller);
        GroupEntity snapshot = loadActiveGroupOrThrow(id);
        KeycloakGroupGovernanceSnapshot kcSnapshot = inspectKeycloakGovernanceIfBound(
                caller.tenantRealm(), snapshot);

        boolean effectiveProtected = isEffectivelyProtected(snapshot, kcSnapshot);
        Set<String> groupEffectiveRoles = mergeGroupRoles(
                snapshot.getDesiredRoles(), kcSnapshot != null ? kcSnapshot.effectiveRoles() : Set.of());
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(
                caller.tenantRealm(), snapshot, kcSnapshot);

        Set<String> rolesToExpand = collectRolesForBatchExpansion(
                caller.directRoles(), groupEffectiveRoles, List.of(), memberEffectiveRoles);
        RoleGovernancePolicy scopedPolicy = withBatchClosures(caller.tenantRealm(), rolesToExpand);

        // Evaluate governance BEFORE subgroup check so higher-tier descendant members return 403, not 409
        scopedPolicy.assertCanDeleteGroup(
                caller.tenantRealm(),
                callerSub,
                caller.directRoles(),
                effectiveProtected,
                groupEffectiveRoles,
                memberEffectiveRoles
        );

        if (kcSnapshot != null && kcSnapshot.hasSubgroups()) {
            throw new ApiException(
                    ApiErrorCode.GROUP_HAS_SUBGROUPS,
                    "Cannot delete group '" + id + "' while active subgroups exist in Keycloak."
            );
        }

        persistenceService.deleteGroupTx(id, snapshot.getOptLockVersion(), snapshot.getGroupId(), caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
    }

    public GroupResponse updateGroupRoles(Long id, UpdateGroupRolesRequest request, CallerPrincipal caller) {
        String callerSub = requireAuthenticatedSubject(caller);
        List<String> normalizedRoles = UserPersistenceService.normalizeStringList(request.roles(), "roles");
        GroupEntity snapshot = loadActiveGroupOrThrow(id);
        if (!Objects.equals(request.version(), snapshot.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }

        KeycloakGroupGovernanceSnapshot kcSnapshot = inspectKeycloakGovernanceIfBound(
                caller.tenantRealm(), snapshot);
        boolean effectiveProtected = isEffectivelyProtected(snapshot, kcSnapshot);
        Set<String> currentGroupDirectEffectiveRoles = mergeGroupRoles(
                snapshot.getDesiredRoles(), kcSnapshot != null ? kcSnapshot.directEffectiveRoles() : Set.of());
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(
                caller.tenantRealm(), snapshot, kcSnapshot);

        Set<String> allRolesToExpand = collectRolesForBatchExpansion(
                caller.directRoles(), currentGroupDirectEffectiveRoles, normalizedRoles, memberEffectiveRoles);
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

        scopedPolicy.assertCanUpdateGroupRoles(
                caller.tenantRealm(),
                callerSub,
                caller.directRoles(),
                effectiveProtected,
                currentGroupDirectEffectiveRoles,
                normalizedRoles,
                memberEffectiveRoles
        );

        GroupResponse updated = persistenceService.updateGroupRolesTx(
                id, request, normalizedRoles, snapshot.getGroupId(), caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return updated;
    }

    public GroupSyncResponse syncGroups(CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        // Groups created or changed after this moment are newer than the Keycloak list and must not be removed by it.
        Instant keycloakFetchedAt = Instant.now();
        List<KeycloakRealmGroupSummary> summaries = keycloakGroupSyncClient.fetchAllRealmGroups(caller.tenantRealm());
        if (summaries == null || summaries.isEmpty()) {
            return persistenceService.syncGroupsTx(List.of(), caller, keycloakFetchedAt);
        }

        Set<String> allRoles = new LinkedHashSet<>();
        for (KeycloakRealmGroupSummary summary : summaries) {
            if (summary != null) {
                addNonBlank(summary.effectiveRoles(), allRoles);
                addNonBlank(summary.directRoles(), allRoles);
            }
        }
        RoleGovernancePolicy scopedPolicy = withBatchClosures(caller.tenantRealm(), allRoles);

        List<GroupPersistenceService.SyncGroupCandidate> candidates = new ArrayList<>(summaries.size());
        for (KeycloakRealmGroupSummary summary : summaries) {
            if (summary == null) {
                continue;
            }
            Set<String> groupRoles = new LinkedHashSet<>();
            addNonBlank(summary.effectiveRoles(), groupRoles);
            addNonBlank(summary.directRoles(), groupRoles);
            Set<String> expanded = scopedPolicy.expandEffectiveRoles(caller.tenantRealm(), groupRoles);
            RoleTier highestTier = scopedPolicy.highestTier(expanded);
            boolean autoProtected = summary.protectedAttribute()
                    || highestTier == RoleTier.TIER_0_PLATFORM
                    || highestTier == RoleTier.TIER_1_APPROVER;
            candidates.add(new GroupPersistenceService.SyncGroupCandidate(summary, autoProtected));
        }

        return persistenceService.syncGroupsTx(candidates, caller, keycloakFetchedAt);
    }

    private KeycloakGroupGovernanceSnapshot inspectKeycloakGovernanceIfBound(
            String tenantRealm, GroupEntity snapshot) {
        if (snapshot.getGroupId() == null || snapshot.getGroupId().isBlank()) {
            return null;
        }
        return keycloakGroupSyncClient.inspectGroupGovernance(tenantRealm, snapshot.getGroupId());
    }

    private Map<String, Set<String>> mergeMemberEffectiveRoles(
            String tenantRealm,
            GroupEntity snapshot,
            KeycloakGroupGovernanceSnapshot kcSnapshot) {
        Map<String, Set<String>> merged = new LinkedHashMap<>();
        if (kcSnapshot != null) {
            Set<String> memberSubs = new LinkedHashSet<>(kcSnapshot.memberKeycloakSubs());
            if (kcSnapshot.memberEffectiveRoles() != null) {
                memberSubs.addAll(kcSnapshot.memberEffectiveRoles().keySet());
            }
            for (String sub : memberSubs) {
                if (sub != null && !sub.isBlank()) {
                    Set<String> kcRoles = kcSnapshot.memberEffectiveRoles() != null
                            ? kcSnapshot.memberEffectiveRoles().getOrDefault(sub, Set.of())
                            : Set.of();
                    merged.put(sub.trim(), new LinkedHashSet<>(kcRoles));
                }
            }
        }

        List<UserEntity> collectedDbUsers = new ArrayList<>();
        if (!merged.isEmpty()) {
            List<UserEntity> bySub = userRepository.findByKeycloakSubIn(merged.keySet());
            if (bySub != null) {
                collectedDbUsers.addAll(bySub);
            }
        }

        if (groupMembershipScrubStore != null) {
            Set<String> targetAndDescendantIds = collectTargetAndTraversedIds(snapshot, kcSnapshot);
            if (!targetAndDescendantIds.isEmpty()) {
                List<UserEntity> byDesiredGroups =
                        groupMembershipScrubStore.findNonRejectedUsersByDesiredGroups(targetAndDescendantIds);
                if (byDesiredGroups != null) {
                    collectedDbUsers.addAll(byDesiredGroups);
                }
            }
        }

        if (collectedDbUsers.isEmpty()) {
            return merged;
        }

        List<UserEntity> uniqueDbUsers = deduplicateDbUsers(collectedDbUsers);
        Set<String> allDesiredGroupIds = new LinkedHashSet<>();
        String snapshotNumericId = snapshot != null && snapshot.getId() != null
                ? String.valueOf(snapshot.getId()) : null;
        for (UserEntity dbUser : uniqueDbUsers) {
            if (dbUser.getStatus() != UserStatus.REJECTED) {
                addNonBlank(dbUser.getDesiredGroups(), allDesiredGroupIds);
            }
        }
        if (snapshotNumericId != null) {
            allDesiredGroupIds.remove(snapshotNumericId);
        }
        Map<String, KeycloakGroupInspection> desiredGroupInspections =
                inspectDesiredGroupsInBatch(tenantRealm, allDesiredGroupIds);

        for (UserEntity dbUser : uniqueDbUsers) {
            if (dbUser.getStatus() == UserStatus.REJECTED) {
                continue;
            }
            String memberKey = resolveMemberKey(dbUser);
            if (memberKey == null) {
                continue;
            }
            Set<String> target = merged.computeIfAbsent(memberKey, k -> new LinkedHashSet<>());
            addNonBlank(dbUser.getDesiredRoles(), target);
            if (dbUser.getDesiredGroups() != null) {
                for (String rawGroupId : dbUser.getDesiredGroups()) {
                    if (rawGroupId != null && !rawGroupId.isBlank()) {
                        String trimmedGid = rawGroupId.trim();
                        if (snapshotNumericId != null && snapshotNumericId.equals(trimmedGid) && snapshot != null) {
                            addNonBlank(snapshot.getDesiredRoles(), target);
                            if (kcSnapshot != null) {
                                addNonBlank(kcSnapshot.effectiveRoles(), target);
                            }
                            continue;
                        }
                        KeycloakGroupInspection inspection = desiredGroupInspections.get(trimmedGid);
                        if (inspection != null && inspection.effectiveExpandedRoles() != null) {
                            target.addAll(inspection.effectiveExpandedRoles());
                        }
                    }
                }
            }
        }
        return merged;
    }

    private static Set<String> collectTargetAndTraversedIds(
            GroupEntity snapshot, KeycloakGroupGovernanceSnapshot kcSnapshot) {
        Set<String> ids = new LinkedHashSet<>();
        if (snapshot != null) {
            if (snapshot.getId() != null) {
                ids.add(String.valueOf(snapshot.getId()));
            }
            if (snapshot.getGroupId() != null && !snapshot.getGroupId().isBlank()) {
                ids.add(snapshot.getGroupId().trim());
            }
        }
        if (kcSnapshot != null && kcSnapshot.traversedGroupIds() != null) {
            addNonBlank(kcSnapshot.traversedGroupIds(), ids);
        }
        return ids;
    }

    private static List<UserEntity> deduplicateDbUsers(List<UserEntity> users) {
        Map<Long, UserEntity> byId = new LinkedHashMap<>(users.size());
        List<UserEntity> nullIdUsers = new ArrayList<>();
        for (UserEntity user : users) {
            if (user == null) {
                continue;
            }
            if (user.getId() != null) {
                byId.putIfAbsent(user.getId(), user);
            } else {
                nullIdUsers.add(user);
            }
        }
        if (nullIdUsers.isEmpty()) {
            return List.copyOf(byId.values());
        }
        List<UserEntity> combined = new ArrayList<>(byId.size() + nullIdUsers.size());
        combined.addAll(byId.values());
        combined.addAll(nullIdUsers);
        return combined;
    }

    private static String resolveMemberKey(UserEntity dbUser) {
        if (dbUser.getKeycloakSub() != null && !dbUser.getKeycloakSub().isBlank()) {
            return dbUser.getKeycloakSub().trim();
        }
        if (dbUser.getId() != null) {
            return "pending:" + dbUser.getId();
        }
        return null;
    }

    private Map<String, KeycloakGroupInspection> inspectDesiredGroupsInBatch(
            String tenantRealm, Set<String> groupIds) {
        if (groupIds.isEmpty()) {
            return Map.of();
        }
        try {
            Map<String, KeycloakGroupInspection> batched =
                    keycloakUserSyncClient.inspectGroupsWithAncestors(tenantRealm, groupIds);
            if (batched != null && !batched.isEmpty()) {
                return batched;
            }
        } catch (ApiException ex) {
            if (ex.errorCode() != ApiErrorCode.RESOURCE_NOT_FOUND) {
                throw ex;
            }
        }
        Map<String, KeycloakGroupInspection> fallback = new LinkedHashMap<>(groupIds.size());
        for (String groupId : groupIds) {
            try {
                KeycloakGroupInspection inspection =
                        keycloakUserSyncClient.inspectGroupWithAncestors(tenantRealm, groupId);
                if (inspection != null) {
                    fallback.put(groupId, inspection);
                }
            } catch (ApiException ex) {
                if (ex.errorCode() != ApiErrorCode.RESOURCE_NOT_FOUND) {
                    throw ex;
                }
            }
        }
        return fallback;
    }

    private RoleGovernancePolicy withBatchClosures(String tenantRealm, Set<String> rolesToExpand) {
        if (rolesToExpand.isEmpty()) {
            return roleGovernancePolicy;
        }
        Map<String, Set<String>> closures = roleGovernancePolicy.expandEffectiveRolesBatch(
                tenantRealm, rolesToExpand);
        return roleGovernancePolicy.withPrecomputedClosures(closures);
    }

    private static Set<String> collectRolesForBatchExpansion(
            Collection<String> callerRoles,
            Collection<String> currentGroupRoles,
            Collection<String> desiredGroupRoles,
            Map<String, Set<String>> memberEffectiveRoles) {
        Set<String> roles = new LinkedHashSet<>();
        addNonBlank(callerRoles, roles);
        addNonBlank(currentGroupRoles, roles);
        addNonBlank(desiredGroupRoles, roles);
        if (memberEffectiveRoles != null) {
            for (Set<String> memberRoles : memberEffectiveRoles.values()) {
                addNonBlank(memberRoles, roles);
            }
        }
        return roles;
    }

    private static Set<String> mergeGroupRoles(Collection<String> desiredRoles, Collection<String> kcEffectiveRoles) {
        Set<String> merged = new LinkedHashSet<>();
        addNonBlank(desiredRoles, merged);
        addNonBlank(kcEffectiveRoles, merged);
        return merged;
    }

    private static boolean isEffectivelyProtected(
            GroupEntity snapshot, KeycloakGroupGovernanceSnapshot kcSnapshot) {
        return snapshot.isProtectedGroup() || (kcSnapshot != null && kcSnapshot.protectedAttribute());
    }

    private GroupEntity loadActiveGroupOrThrow(Long id) {
        return groupRepository.findByIdAndStatus(id, GroupStatus.ACTIVE)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Group '" + id + "' was not found."
                ));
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

    private static String requireAuthenticatedSubject(CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        return caller.subject().trim();
    }

    private static Sort parseSort(String sortParam) {
        if (sortParam == null || sortParam.isBlank()) {
            return Sort.by(Sort.Direction.DESC, "createdAt");
        }
        String[] parts = sortParam.split(",", -1);
        if (parts.length > 2) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Invalid sort parameter format.");
        }
        String property = parts[0].trim();
        if (!ALLOWED_SORT_PROPERTIES.contains(property)) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Sort property '" + ProblemDetailFactory.sanitizeForLog(property) + "' is not allowed."
            );
        }
        Sort.Direction direction = Sort.Direction.DESC;
        if (parts.length == 2 && !parts[1].isBlank()) {
            try {
                direction = Sort.Direction.fromString(parts[1].trim());
            } catch (IllegalArgumentException ex) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Sort direction must be 'asc' or 'desc'.");
            }
        }
        return Sort.by(direction, property);
    }
}
