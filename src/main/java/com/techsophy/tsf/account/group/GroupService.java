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
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
    private final GroupPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final KeycloakGroupSyncClient keycloakGroupSyncClient;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final OutboxService outboxService;

    public GroupService(
            GroupRepository groupRepository,
            UserRepository userRepository,
            GroupPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this.groupRepository = groupRepository;
        this.userRepository = userRepository;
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
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(kcSnapshot);

        Set<String> rolesToExpand = collectRolesForBatchExpansion(
                caller.directRoles(), Set.of(), List.of(), memberEffectiveRoles);
        RoleGovernancePolicy scopedPolicy = withBatchClosures(caller.tenantRealm(), rolesToExpand);
        scopedPolicy.assertCanMutateGroupGovernance(
                caller.tenantRealm(),
                caller.directRoles(),
                effectiveProtected,
                memberEffectiveRoles
        );

        GroupResponse updated = persistenceService.updateGroupTx(id, request, caller);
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
        String callerSub = requireAuthenticatedSubject(caller);
        GroupEntity snapshot = loadActiveGroupOrThrow(id);
        KeycloakGroupGovernanceSnapshot kcSnapshot = inspectKeycloakGovernanceIfBound(
                caller.tenantRealm(), snapshot);

        boolean effectiveProtected = isEffectivelyProtected(snapshot, kcSnapshot);
        Set<String> groupEffectiveRoles = mergeGroupRoles(
                snapshot.getDesiredRoles(), kcSnapshot != null ? kcSnapshot.effectiveRoles() : Set.of());
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(kcSnapshot);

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

        persistenceService.deleteGroupTx(id, snapshot.getOptLockVersion(), caller);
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
        Set<String> currentGroupEffectiveRoles = mergeGroupRoles(
                snapshot.getDesiredRoles(), kcSnapshot != null ? kcSnapshot.effectiveRoles() : Set.of());
        Map<String, Set<String>> memberEffectiveRoles = mergeMemberEffectiveRoles(kcSnapshot);

        Set<String> allRolesToExpand = collectRolesForBatchExpansion(
                caller.directRoles(), currentGroupEffectiveRoles, normalizedRoles, memberEffectiveRoles);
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
                currentGroupEffectiveRoles,
                normalizedRoles,
                memberEffectiveRoles
        );

        GroupResponse updated = persistenceService.updateGroupRolesTx(id, request, normalizedRoles, caller);
        OutboxService.dispatchPendingBatchAsyncSafely(
                outboxService, caller.tenantRealm(), POST_MUTATION_DISPATCH_ITERATIONS);
        return updated;
    }

    public GroupSyncResponse syncGroups(CallerPrincipal caller) {
        requireAuthenticatedSubject(caller);
        List<KeycloakRealmGroupSummary> summaries = keycloakGroupSyncClient.fetchAllRealmGroups(caller.tenantRealm());
        if (summaries == null || summaries.isEmpty()) {
            return persistenceService.syncGroupsTx(List.of(), caller);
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

        return persistenceService.syncGroupsTx(candidates, caller);
    }

    private KeycloakGroupGovernanceSnapshot inspectKeycloakGovernanceIfBound(
            String tenantRealm, GroupEntity snapshot) {
        if (snapshot.getGroupId() == null || snapshot.getGroupId().isBlank()) {
            return null;
        }
        return keycloakGroupSyncClient.inspectGroupGovernance(tenantRealm, snapshot.getGroupId());
    }

    private Map<String, Set<String>> mergeMemberEffectiveRoles(KeycloakGroupGovernanceSnapshot kcSnapshot) {
        if (kcSnapshot == null) {
            return Map.of();
        }
        Set<String> memberSubs = new LinkedHashSet<>(kcSnapshot.memberKeycloakSubs());
        if (kcSnapshot.memberEffectiveRoles() != null) {
            memberSubs.addAll(kcSnapshot.memberEffectiveRoles().keySet());
        }
        if (memberSubs.isEmpty()) {
            return Map.of();
        }

        Map<String, Set<String>> merged = new LinkedHashMap<>(memberSubs.size());
        for (String sub : memberSubs) {
            if (sub != null && !sub.isBlank()) {
                Set<String> kcRoles = kcSnapshot.memberEffectiveRoles() != null
                        ? kcSnapshot.memberEffectiveRoles().getOrDefault(sub, Set.of())
                        : Set.of();
                merged.put(sub.trim(), new LinkedHashSet<>(kcRoles));
            }
        }

        List<UserEntity> dbUsers = userRepository.findByKeycloakSubIn(merged.keySet());
        if (dbUsers != null) {
            for (UserEntity dbUser : dbUsers) {
                if (dbUser == null || dbUser.getKeycloakSub() == null || dbUser.getKeycloakSub().isBlank()) {
                    continue;
                }
                Set<String> target = merged.computeIfAbsent(
                        dbUser.getKeycloakSub().trim(), k -> new LinkedHashSet<>());
                addNonBlank(dbUser.getDesiredRoles(), target);
            }
        }
        return merged;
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
