package com.techsophy.tsf.account.group;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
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
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for GroupService and GroupPersistenceService covering UC-GRP-01..06,
 * canonical lock ordering, DB+KC member role merging, bidirectional governance, and sync edge cases.
 */
class GroupServiceTest {

    private static final String REALM = "acme";
    private static final CallerPrincipal OPERATOR = new CallerPrincipal(
            "op-sub-1", REALM, Set.of("awgment-account-all"), false);
    private static final CallerPrincipal APPROVER = new CallerPrincipal(
            "approver-sub-1", REALM, Set.of("awgment-account-admin"), false);

    private GroupRepository groupRepository;
    private UserRepository userRepository;
    private GroupMembershipScrubStore scrubStore;
    private OutboxService outboxService;
    private SecurityAuditService securityAuditService;
    private KeycloakGroupSyncClient keycloakGroupSyncClient;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private IdGeneratorImpl idGenerator;
    private GroupService groupService;

    @BeforeEach
    void setUp() {
        groupRepository = mock(GroupRepository.class);
        userRepository = mock(UserRepository.class);
        scrubStore = mock(GroupMembershipScrubStore.class);
        outboxService = mock(OutboxService.class);
        securityAuditService = mock(SecurityAuditService.class);
        keycloakGroupSyncClient = mock(KeycloakGroupSyncClient.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        idGenerator = mock(IdGeneratorImpl.class);

        AtomicLong idSeq = new AtomicLong(6000L);
        when(idGenerator.nextId()).thenAnswer(inv -> BigInteger.valueOf(idSeq.incrementAndGet()));
        when(groupRepository.saveAndFlush(any(GroupEntity.class))).thenAnswer(inv -> {
            GroupEntity entity = inv.getArgument(0);
            if (entity.getOptLockVersion() == null) {
                entity.setOptLockVersion(0L);
            }
            if (entity.getCreatedAt() == null) {
                entity.setCreatedAt(Instant.now());
            }
            entity.setUpdatedAt(Instant.now());
            return entity;
        });

        Map<String, List<String>> compositeGraph = Map.of(
                "wrapper-tier1", List.of("awgment-account-admin"),
                "wrapper-tier2-acl", List.of("awgment-acl-read"),
                "wrapper-tier3", List.of("editor", "viewer")
        );
        RoleCompositeExpander expander = (realm, roles) ->
                RoleGovernancePolicy.expandClosureBfs(roles, r -> compositeGraph.getOrDefault(r, List.of()));
        RoleGovernancePolicy roleGovernancePolicy = new RoleGovernancePolicy(expander);

        when(keycloakUserSyncClient.validateAndExpandRoles(eq(REALM), anyCollection(), anyCollection()))
                .thenAnswer(inv -> {
                    @SuppressWarnings("unchecked")
                    Collection<String> toValidate = inv.getArgument(1);
                    @SuppressWarnings("unchecked")
                    Collection<String> toExpand = inv.getArgument(2);
                    Set<String> missing = new java.util.LinkedHashSet<>();
                    for (String role : toValidate) {
                        if ("unknown-role".equals(role)) {
                            missing.add(role);
                        }
                    }
                    Map<String, Set<String>> closures = roleGovernancePolicy.expandEffectiveRolesBatch(REALM, toExpand);
                    return new RoleValidationAndClosures(missing, closures);
                });

        GroupPersistenceService persistenceService = new GroupPersistenceService(
                groupRepository,
                scrubStore,
                outboxService,
                securityAuditService,
                idGenerator
        );
        groupService = new GroupService(
                groupRepository,
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                keycloakGroupSyncClient,
                keycloakUserSyncClient,
                outboxService
        );
    }

    @Test
    void createGroupShouldPersistEnqueueBeforeSaveAuditAndDispatch() {
        when(groupRepository.existsActiveByNameIgnoreCase("Engineering")).thenReturn(false);
        doThrow(new RuntimeException("async busy")).when(outboxService).dispatchPendingBatchAsync(eq(REALM), anyInt());

        GroupResponse created = groupService.createGroup(
                new CreateGroupRequest("  Engineering  ", "  Core team  "), OPERATOR);

        assertThat(created.id()).isEqualTo(6001L);
        assertThat(created.name()).isEqualTo("Engineering");
        assertThat(created.description()).isEqualTo("Core team");
        assertThat(created.origin()).isEqualTo(GroupOrigin.AWGMENT_MANAGED);
        assertThat(created.status()).isEqualTo(GroupStatus.ACTIVE);
        assertThat(created.desiredRoles()).isEmpty();
        assertThat(created.syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        InOrder order = inOrder(outboxService, groupRepository);
        order.verify(outboxService).enqueueGroupReconcile(6001L, 1L);
        order.verify(groupRepository).saveAndFlush(any(GroupEntity.class));
        verify(securityAuditService).record(
                eq("GROUP_CREATED"), eq("GROUP"), eq("6001"),
                eq(AuditOutcome.SUCCESS), eq("op-sub-1"), isNull(), any());
    }

    @Test
    void createGroupShouldRejectDuplicateActiveName() {
        when(groupRepository.existsActiveByNameIgnoreCase("Engineering")).thenReturn(true);

        assertThatThrownBy(() -> groupService.createGroup(new CreateGroupRequest("Engineering", null), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        verifyNoInteractions(outboxService);
    }

    @Test
    void updateGroupShouldEnforceVersionProtectedGroupHigherTierMembersAndCanonicalLockOrder() {
        GroupEntity existing = groupEntity(6001L, "kc-g-1", "OldName", false, List.of("viewer"), 2L);
        existing.setSyncVersion(1L);
        when(groupRepository.findByIdAndStatus(6001L, GroupStatus.ACTIVE)).thenReturn(Optional.of(existing));

        // 1. Stale version -> 409 CONCURRENT_MODIFICATION
        assertThatThrownBy(() -> groupService.updateGroup(
                6001L, new UpdateGroupRequest("NewName", "desc", 1L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        // 2. Protected group -> 403 HIGHER_TIER_MEMBER_AFFECTED (even for Tier 1 approver)
        GroupEntity protectedEntity = groupEntity(6002L, "kc-g-2", "Protected", true, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6002L, GroupStatus.ACTIVE)).thenReturn(Optional.of(protectedEntity));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-2"))
                .thenReturn(snapshot("kc-g-2", false, true, Set.of("viewer"), Set.of("viewer"), Map.of()));
        assertThatThrownBy(() -> groupService.updateGroup(
                6002L, new UpdateGroupRequest("Renamed", null, 0L), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // 3. Unsynced DB Tier 1 admin merged via userRepository.findByKeycloakSubIn -> 403 HIGHER_TIER_MEMBER_AFFECTED
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-1"))
                .thenReturn(snapshot("kc-g-1", false, false, Set.of("viewer"), Set.of("viewer"),
                        Map.of("sub-newly-promoted", Set.of("awgment-user"))));
        UserEntity dbPromotedAdmin = new UserEntity();
        dbPromotedAdmin.setKeycloakSub("sub-newly-promoted");
        dbPromotedAdmin.setStatus(UserStatus.ACTIVE);
        dbPromotedAdmin.setDesiredRoles(List.of("wrapper-tier1"));
        when(userRepository.findByKeycloakSubIn(Set.of("sub-newly-promoted")))
                .thenReturn(List.of(dbPromotedAdmin));

        assertThatThrownBy(() -> groupService.updateGroup(
                6001L, new UpdateGroupRequest("NewName", "desc", 2L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // 4. Duplicate name -> 409 DUPLICATE_RESOURCE
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-1"))
                .thenReturn(snapshot("kc-g-1", false, false, Set.of("viewer"), Set.of("viewer"), Map.of()));
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("Taken", 6001L)).thenReturn(true);
        assertThatThrownBy(() -> groupService.updateGroup(
                6001L, new UpdateGroupRequest("Taken", "desc", 2L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        // 5. Happy path -> enqueueGroupReconcile BEFORE saveAndFlush
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("NewName", 6001L)).thenReturn(false);
        GroupResponse updated = groupService.updateGroup(
                6001L, new UpdateGroupRequest("  NewName  ", "  New Desc  ", 2L), OPERATOR);

        assertThat(updated.name()).isEqualTo("NewName");
        assertThat(updated.description()).isEqualTo("New Desc");
        assertThat(updated.syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        InOrder order = inOrder(outboxService, groupRepository);
        order.verify(outboxService).enqueueGroupReconcile(6001L, 2L);
        order.verify(groupRepository).saveAndFlush(any(GroupEntity.class));
        verify(outboxService).dispatchPendingBatchAsync(eq(REALM), anyInt());
    }

    @Test
    void listAndGetGroupShouldFilterSortAndEnrichLiveRoles() {
        GroupEntity group = groupEntity(6001L, "kc-g-1", "Eng", false, List.of("editor"), 1L);
        when(groupRepository.findAll(
                org.mockito.ArgumentMatchers.<Specification<GroupEntity>>any(),
                any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(group)));

        PageResponse<GroupResponse> page = groupService.listGroups(
                "Eng", List.of(6001L), GroupOrigin.AWGMENT_MANAGED, 0, 20, "name,asc");
        assertThat(page.content()).hasSize(1);
        assertThat(page.content().getFirst().liveRoles()).isNull();

        // Invalid sort / bounds
        assertThatThrownBy(() -> groupService.listGroups(null, null, null, 0, 20, "secretField,asc"))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> groupService.listGroups(null, null, null, 0, 20, "name,sideways"))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // getGroup enriches liveRoles from KC
        when(groupRepository.findByIdAndStatus(6001L, GroupStatus.ACTIVE)).thenReturn(Optional.of(group));
        when(keycloakGroupSyncClient.fetchGroupDirectRoles(REALM, "kc-g-1"))
                .thenReturn(Set.of("viewer", "editor"));

        GroupResponse fetched = groupService.getGroup(6001L, OPERATOR);
        assertThat(fetched.liveRoles()).containsExactly("editor", "viewer");

        // getGroup on missing / tombstoned group -> 404
        when(groupRepository.findByIdAndStatus(999L, GroupStatus.ACTIVE)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> groupService.getGroup(999L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);
    }

    @Test
    void deleteGroupShouldEvaluateGovernanceBeforeSubgroupsThenTombstoneAndScrubInCanonicalOrder() {
        GroupEntity parent = groupEntity(6001L, "kc-parent", "Parent", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6001L, GroupStatus.ACTIVE)).thenReturn(Optional.of(parent));

        // 1. Parent has subgroups AND a Tier 1 member -> 403 HIGHER_TIER_MEMBER_AFFECTED MUST win over 409 GROUP_HAS_SUBGROUPS
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-parent"))
                .thenReturn(snapshot("kc-parent", true, false, Set.of("viewer"), Set.of("viewer"),
                        Map.of("sub-tier1", Set.of("awgment-account-admin"))));
        when(userRepository.findByKeycloakSubIn(anyCollection())).thenReturn(List.of());

        assertThatThrownBy(() -> groupService.deleteGroup(6001L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // 2. Self-action revoking caller's own governance role -> 403 SELF_ACTION_FORBIDDEN
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-parent"))
                .thenReturn(snapshot("kc-parent", false, false,
                        Set.of("awgment-account-all"), Set.of("awgment-account-all"),
                        Map.of("op-sub-1", Set.of("awgment-account-all"))));
        assertThatThrownBy(() -> groupService.deleteGroup(6001L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.SELF_ACTION_FORBIDDEN);

        // 3. Governance passes, hasSubgroups == true -> 409 GROUP_HAS_SUBGROUPS
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-parent"))
                .thenReturn(snapshot("kc-parent", true, false, Set.of("viewer"), Set.of("viewer"),
                        Map.of("sub-user", Set.of("viewer"))));
        assertThatThrownBy(() -> groupService.deleteGroup(6001L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.GROUP_HAS_SUBGROUPS);

        // 4. Leaf delete -> canonical lock order: enqueueGroupReconcile -> saveAndFlush(DELETED) -> scrubDeletedGroupFromUsers
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-parent"))
                .thenReturn(snapshot("kc-parent", false, false, Set.of("viewer"), Set.of("viewer"),
                        Map.of("sub-user", Set.of("viewer"))));
        when(scrubStore.scrubDeletedGroupFromUsers(6001L, "kc-parent")).thenReturn(2);

        groupService.deleteGroup(6001L, OPERATOR);

        InOrder order = inOrder(outboxService, groupRepository, scrubStore, securityAuditService);
        order.verify(outboxService).enqueueGroupReconcile(6001L, 2L);
        order.verify(groupRepository).saveAndFlush(any(GroupEntity.class));
        order.verify(scrubStore).scrubDeletedGroupFromUsers(6001L, "kc-parent");
        order.verify(securityAuditService).record(
                eq("GROUP_DELETED"), eq("GROUP"), eq("6001"),
                eq(AuditOutcome.SUCCESS), eq("op-sub-1"), isNull(), any());
        assertThat(parent.getStatus()).isEqualTo(GroupStatus.DELETED);
        assertThat(parent.getSyncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);
    }

    @Test
    void updateGroupRolesShouldValidateRolesEnforceGovernanceAndPersistInCanonicalOrder() {
        GroupEntity group = groupEntity(6001L, "kc-g-1", "Eng", false, List.of("viewer"), 1L);
        when(groupRepository.findByIdAndStatus(6001L, GroupStatus.ACTIVE)).thenReturn(Optional.of(group));

        // 1. Stale version -> 409
        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6001L, new UpdateGroupRolesRequest(0L, List.of("editor")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-1"))
                .thenReturn(snapshot("kc-g-1", false, false, Set.of("viewer"), Set.of("viewer"), Map.of()));

        // 2. Unknown role -> 400 VALIDATION_FAILED
        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6001L, new UpdateGroupRolesRequest(1L, List.of("unknown-role")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // 3. Composite Tier 1 escalation -> 403 ROLE_ESCALATION_FORBIDDEN
        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6001L, new UpdateGroupRolesRequest(1L, List.of("wrapper-tier1")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // 4. Higher-tier member -> 403 HIGHER_TIER_MEMBER_AFFECTED
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-1"))
                .thenReturn(snapshot("kc-g-1", false, false, Set.of("viewer"), Set.of("viewer"),
                        Map.of("sub-admin", Set.of("awgment-account-admin"))));
        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6001L, new UpdateGroupRolesRequest(1L, List.of("editor")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // 5. Happy path
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-g-1"))
                .thenReturn(snapshot("kc-g-1", false, false, Set.of("viewer"), Set.of("viewer"), Map.of()));
        GroupResponse updated = groupService.updateGroupRoles(
                6001L, new UpdateGroupRolesRequest(1L, List.of("editor", "editor", "awgment-user")), OPERATOR);

        assertThat(updated.desiredRoles()).containsExactly("editor", "awgment-user");
        InOrder order = inOrder(outboxService, groupRepository);
        order.verify(outboxService).enqueueGroupReconcile(6001L, 2L);
        order.verify(groupRepository).saveAndFlush(any(GroupEntity.class));
    }

    @Test
    void syncGroupsShouldImportUpdateSkipPendingOrDeletedAndDisambiguateDuplicateNames() {
        GroupEntity syncedImported = groupEntity(6001L, "kc-imported", "Old-Imported", false, List.of("viewer"), 0L);
        syncedImported.setOrigin(GroupOrigin.KEYCLOAK_IMPORTED);
        syncedImported.setSyncStatus(SyncStatus.SYNCED);

        GroupEntity pendingLocal = groupEntity(6002L, "kc-pending", "Local-Rename", false, List.of("editor"), 0L);
        pendingLocal.setSyncStatus(SyncStatus.PENDING_SYNC);

        GroupEntity tombstone = groupEntity(6003L, "kc-deleted", "Old-Deleted", false, List.of(), 0L);
        tombstone.setStatus(GroupStatus.DELETED);
        tombstone.setSyncStatus(SyncStatus.SYNCED);

        GroupEntity syncedManaged = groupEntity(6004L, "kc-managed", "Managed-Group", false, List.of("viewer"), 0L);
        syncedManaged.setSyncStatus(SyncStatus.SYNCED);

        when(groupRepository.findAll()).thenReturn(List.of(syncedImported, pendingLocal, tombstone, syncedManaged));
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(List.of(
                new KeycloakRealmGroupSummary("kc-imported", "Renamed-Imported", "/Renamed-Imported",
                        false, List.of("editor"), Set.of("editor")),
                new KeycloakRealmGroupSummary("kc-pending", "KC-Old-Name", "/KC-Old-Name",
                        false, List.of("viewer"), Set.of("viewer")),
                new KeycloakRealmGroupSummary("kc-deleted", "Old-Deleted", "/Old-Deleted",
                        false, List.of("viewer"), Set.of("viewer")),
                new KeycloakRealmGroupSummary("kc-managed", "Managed-Group", "/Managed-Group",
                        false, List.of("viewer"), Set.of("viewer")),
                new KeycloakRealmGroupSummary("kc-dup-1", "Admins", "/dept-a/Admins",
                        false, List.of("wrapper-tier1"), Set.of("wrapper-tier1", "awgment-account-admin")),
                new KeycloakRealmGroupSummary("kc-dup-2", "Admins", "/dept-b/Admins",
                        false, List.of("viewer"), Set.of("viewer"))
        ));

        GroupSyncResponse syncResp = groupService.syncGroups(OPERATOR);
        assertThat(syncResp.created()).isEqualTo(2);
        assertThat(syncResp.updated()).isEqualTo(1);
        assertThat(syncResp.skippedPendingSync()).isEqualTo(2);
        assertThat(syncResp.total()).isEqualTo(6);

        ArgumentCaptor<GroupEntity> savedCaptor = ArgumentCaptor.forClass(GroupEntity.class);
        verify(groupRepository, org.mockito.Mockito.times(3)).saveAndFlush(savedCaptor.capture());

        List<GroupEntity> saved = savedCaptor.getAllValues();
        GroupEntity updatedImported = saved.stream()
                .filter(g -> "kc-imported".equals(g.getGroupId())).findFirst().orElseThrow();
        assertThat(updatedImported.getName()).isEqualTo("Renamed-Imported");
        assertThat(updatedImported.getDesiredRoles()).containsExactly("editor");

        GroupEntity dup1 = saved.stream()
                .filter(g -> "kc-dup-1".equals(g.getGroupId())).findFirst().orElseThrow();
        GroupEntity dup2 = saved.stream()
                .filter(g -> "kc-dup-2".equals(g.getGroupId())).findFirst().orElseThrow();
        assertThat(dup1.getOrigin()).isEqualTo(GroupOrigin.KEYCLOAK_IMPORTED);
        assertThat(dup1.isProtectedGroup()).isTrue();
        assertThat(dup1.getSyncStatus()).isEqualTo(SyncStatus.SYNCED);
        assertThat(dup1.getName()).isEqualTo("Admins");
        assertThat(dup2.getName()).isNotEqualTo("Admins");
        assertThat(dup2.getName().length()).isLessThanOrEqualTo(100);
        assertThat(dup2.isProtectedGroup()).isFalse();
        assertThat(tombstone.getStatus()).isEqualTo(GroupStatus.DELETED);
    }

    @Test
    void shouldCoverPaginationBoundsFallbackValidationUnboundGroupAndSyncEdgeBranches() throws Exception {
        // Invalid caller & pagination bounds
        assertThatThrownBy(() -> groupService.createGroup(new CreateGroupRequest("Eng", null), null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);
        assertThatThrownBy(() -> groupService.listGroups(null, null, null, -1, 20, null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> groupService.listGroups(null, null, null, 0, 0, null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        List<Long> overIds = new ArrayList<>();
        for (long i = 1; i <= 101; i++) {
            overIds.add(i);
        }
        assertThatThrownBy(() -> groupService.listGroups(null, overIds, null, 0, 20, "name,asc,extra"))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // Unbound group (groupId == null, null desiredRoles, null syncVersion)
        GroupEntity unbound = groupEntity(6010L, null, "UnboundGroup", false, null, 0L);
        unbound.setSyncVersion(null);
        when(groupRepository.findByIdAndStatus(6010L, GroupStatus.ACTIVE)).thenReturn(Optional.of(unbound));

        GroupResponse fetchedUnbound = groupService.getGroup(6010L, OPERATOR);
        assertThat(fetchedUnbound.liveRoles()).isEmpty();

        // Update with null name & null description retains existing name
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("UnboundGroup", 6010L)).thenReturn(false);
        GroupResponse updatedUnbound = groupService.updateGroup(
                6010L, new UpdateGroupRequest(null, null, 0L), OPERATOR);
        assertThat(updatedUnbound.name()).isEqualTo("UnboundGroup");

        // updateGroupRoles fallback when validateAndExpandRoles returns null
        when(keycloakUserSyncClient.validateAndExpandRoles(eq(REALM), anyCollection(), anyCollection()))
                .thenReturn(null);
        when(keycloakUserSyncClient.findMissingRoleNames(REALM, List.of("missing-fallback")))
                .thenReturn(Set.of("missing-fallback"));
        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6010L, new UpdateGroupRolesRequest(0L, List.of("missing-fallback")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        when(keycloakUserSyncClient.findMissingRoleNames(REALM, List.of("viewer"))).thenReturn(Set.of());
        GroupResponse updatedRolesFallback = groupService.updateGroupRoles(
                6010L, new UpdateGroupRolesRequest(0L, List.of("viewer")), OPERATOR);
        assertThat(updatedRolesFallback.desiredRoles()).containsExactly("viewer");

        // syncGroups empty list + AWGMENT_MANAGED autoProtected promotion + >100-char collision name
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(List.of());
        when(groupRepository.findAll()).thenReturn(List.of());
        assertThat(groupService.syncGroups(OPERATOR)).isEqualTo(new GroupSyncResponse(0, 0, 0, 0));

        GroupEntity managedPromoted = groupEntity(6011L, "kc-managed-promote", "ManagedPromote", false, List.of(), 0L);
        managedPromoted.setOrigin(GroupOrigin.AWGMENT_MANAGED);
        managedPromoted.setSyncStatus(SyncStatus.SYNCED);
        String longName = "X".repeat(120);
        GroupEntity existingLong = groupEntity(6012L, "kc-existing-long", longName.substring(0, 100), false, List.of(), 0L);
        existingLong.setSyncStatus(SyncStatus.SYNCED);
        when(groupRepository.findAll()).thenReturn(List.of(managedPromoted, existingLong));
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(List.of(
                new KeycloakRealmGroupSummary("kc-managed-promote", "ManagedPromote", "/ManagedPromote",
                        true, List.of(), Set.of()),
                new KeycloakRealmGroupSummary("kc-long-dup", longName, "/dup/" + longName,
                        false, List.of("viewer"), Set.of("viewer"))
        ));
        GroupSyncResponse promotedResp = groupService.syncGroups(OPERATOR);
        assertThat(promotedResp.updated()).isEqualTo(1);
        assertThat(promotedResp.created()).isEqualTo(1);
        assertThat(managedPromoted.isProtectedGroup()).isTrue();

        // Direct GroupPersistenceService protected/missing guards
        GroupPersistenceService directPersistence = new GroupPersistenceService(
                groupRepository, scrubStore, outboxService, securityAuditService, idGenerator);
        GroupEntity protectedDirect = groupEntity(6013L, "kc-p", "Prot", true, List.of(), 0L);
        when(groupRepository.findByIdAndStatus(6013L, GroupStatus.ACTIVE)).thenReturn(Optional.of(protectedDirect));
        assertThatThrownBy(() -> directPersistence.updateGroupTx(6013L, new UpdateGroupRequest("N", null, 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);
        assertThatThrownBy(() -> directPersistence.deleteGroupTx(6013L, 0L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);
        assertThatThrownBy(() -> directPersistence.updateGroupRolesTx(
                6013L, new UpdateGroupRolesRequest(0L, List.of()), List.of(), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // Sort single-part & trailing-comma & null/empty liveRoles & null/blank sync edge branches
        when(groupRepository.findAll(
                org.mockito.ArgumentMatchers.<Specification<GroupEntity>>any(),
                any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));
        assertThat(groupService.listGroups(null, null, null, 0, 20, "name").content()).isEmpty();
        assertThat(groupService.listGroups(null, null, null, 0, 20, "name,").content()).isEmpty();

        GroupEntity emptyRolesKc = groupEntity(6014L, "kc-empty-roles", "EmptyRoles", false, List.of(), 0L);
        when(groupRepository.findByIdAndStatus(6014L, GroupStatus.ACTIVE)).thenReturn(Optional.of(emptyRolesKc));
        when(keycloakGroupSyncClient.fetchGroupDirectRoles(REALM, "kc-empty-roles")).thenReturn(null);
        assertThat(groupService.getGroup(6014L, OPERATOR).liveRoles()).isEmpty();

        // Member merging edge cases: memberEffectiveRoles == null on snapshot, blank sub, dbUser null/blank sub
        KeycloakGroupGovernanceSnapshot blankMemberSnapshot = new KeycloakGroupGovernanceSnapshot(
                "kc-empty-roles", "EmptyRoles", "/EmptyRoles", false, false,
                Set.of(), Set.of(), Set.of("sub-1", " "),
                Map.of("sub-1", Set.of("viewer")));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-empty-roles")).thenReturn(blankMemberSnapshot);
        UserEntity blankSubUser = new UserEntity();
        blankSubUser.setKeycloakSub(" ");
        when(userRepository.findByKeycloakSubIn(anyCollection()))
                .thenReturn(java.util.Arrays.asList(null, blankSubUser));
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("EmptyRoles", 6014L)).thenReturn(false);
        assertThat(groupService.updateGroup(6014L, new UpdateGroupRequest("EmptyRoles", null, 0L), OPERATOR)
                .name()).isEqualTo("EmptyRoles");

        // syncGroups: null fetchAllRealmGroups, null/blank entry, blank name, 3-way collision counter fallback, TIER_0_PLATFORM
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(null);
        assertThat(groupService.syncGroups(OPERATOR)).isEqualTo(new GroupSyncResponse(0, 0, 0, 0));

        GroupEntity existingImportedNullName = groupEntity(6015L, "kc-imp-null", null, false, List.of(), 0L);
        existingImportedNullName.setOrigin(GroupOrigin.KEYCLOAK_IMPORTED);
        existingImportedNullName.setSyncStatus(SyncStatus.SYNCED);

        GroupEntity syncedManagedUnchanged = groupEntity(6016L, "kc-man-ok", "ManOk", true, List.of(), 0L);
        syncedManagedUnchanged.setSyncStatus(SyncStatus.SYNCED);

        // Pre-populate collision names for counter=2 branch in resolveCollisionSafeName
        String collBase = "DupTeam";
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest("kc-coll-3".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String tag = java.util.HexFormat.of().formatHex(digest, 0, 4);
        GroupEntity existingBase = groupEntity(6017L, "kc-coll-1", collBase, false, List.of(), 0L);
        GroupEntity existingTagged = groupEntity(6018L, "kc-coll-2", collBase + "-" + tag, false, List.of(), 0L);
        existingBase.setSyncStatus(SyncStatus.PENDING_SYNC);
        existingTagged.setSyncStatus(SyncStatus.PENDING_SYNC);

        when(groupRepository.findAll()).thenReturn(List.of(
                existingImportedNullName, syncedManagedUnchanged, existingBase, existingTagged));
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(java.util.Arrays.asList(
                null,
                new KeycloakRealmGroupSummary("  ", "BlankId", "/BlankId", false, List.of(), Set.of()),
                new KeycloakRealmGroupSummary("kc-imp-null", "  ", "/blank", false, List.of(), Set.of()),
                new KeycloakRealmGroupSummary("kc-man-ok", "ManOk", "/ManOk", false, List.of(), Set.of()),
                new KeycloakRealmGroupSummary("kc-coll-3", collBase, "/dup3",
                        false, List.of("awgment-platform-admin"), Set.of("awgment-platform-admin"))
        ));
        GroupSyncResponse edgeSync = groupService.syncGroups(OPERATOR);
        assertThat(edgeSync.created()).isEqualTo(1);
        assertThat(edgeSync.updated()).isEqualTo(1);
        assertThat(existingImportedNullName.getName()).isEqualTo("keycloak-group");

        // Additional branches: blank caller subject, kcSnapshot.protectedAttribute=true, blank description, null dbUsers
        assertThatThrownBy(() -> groupService.createGroup(
                new CreateGroupRequest("Eng", null), new CallerPrincipal("  ", REALM, Set.of(), false)))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        GroupEntity kcProtAttr = groupEntity(6019L, "kc-attr-prot", "AttrProt", false, List.of(), 0L);
        when(groupRepository.findByIdAndStatus(6019L, GroupStatus.ACTIVE)).thenReturn(Optional.of(kcProtAttr));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-attr-prot")).thenReturn(
                new KeycloakGroupGovernanceSnapshot("kc-attr-prot", "AttrProt", "/AttrProt",
                        false, true, Set.of(), Set.of(), Set.of(), Map.of()));
        assertThatThrownBy(() -> groupService.updateGroup(
                6019L, new UpdateGroupRequest("AttrProt2", "   ", 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // null dbUsers from userRepository.findByKeycloakSubIn & blank description trimToNull
        GroupEntity nullDbUsersGrp = groupEntity(6020L, "kc-null-db", "NullDb", false, List.of(), 0L);
        when(groupRepository.findByIdAndStatus(6020L, GroupStatus.ACTIVE)).thenReturn(Optional.of(nullDbUsersGrp));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-null-db")).thenReturn(
                new KeycloakGroupGovernanceSnapshot("kc-null-db", "NullDb", "/NullDb",
                        false, false, Set.of("viewer"), Set.of("viewer"),
                        Set.of("sub-x"), Map.of("sub-x", Set.of("viewer"))));
        when(userRepository.findByKeycloakSubIn(anyCollection())).thenReturn(null);
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("NullDb", 6020L)).thenReturn(false);
        GroupResponse clearedDesc = groupService.updateGroup(
                6020L, new UpdateGroupRequest("NullDb", "   ", 0L), OPERATOR);
        assertThat(clearedDesc.description()).isNull();

        // Direct persistence: RESOURCE_NOT_FOUND + null expectedVersion on deleteGroupTx + blank sync candidate
        when(groupRepository.findByIdAndStatus(9090L, GroupStatus.ACTIVE)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> directPersistence.updateGroupTx(9090L, new UpdateGroupRequest("X", null, 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);
        GroupEntity delNullVer = groupEntity(6021L, null, "DelNullVer", false, List.of(), 0L);
        delNullVer.setSyncVersion(null);
        when(groupRepository.findByIdAndStatus(6021L, GroupStatus.ACTIVE)).thenReturn(Optional.of(delNullVer));
        when(scrubStore.scrubDeletedGroupFromUsers(6021L, null)).thenReturn(0);
        directPersistence.deleteGroupTx(6021L, null, OPERATOR);
        assertThat(delNullVer.getStatus()).isEqualTo(GroupStatus.DELETED);

        GroupEntity blankGroupIdExisting = groupEntity(6022L, "   ", "BlankKcId", false, List.of(), 0L);
        when(groupRepository.findAll()).thenReturn(List.of(blankGroupIdExisting));
        GroupSyncResponse nullSummarySync = directPersistence.syncGroupsTx(
                java.util.Arrays.asList(
                        new GroupPersistenceService.SyncGroupCandidate(null, false),
                        new GroupPersistenceService.SyncGroupCandidate(
                                new KeycloakRealmGroupSummary(null, "N", "/N", false, List.of(), Set.of()), false)
                ),
                OPERATOR
        );
        assertThat(nullSummarySync.created()).isZero();

        // Additional GroupService branches: unbound delete & role update (groupId == null) and getGroup with non-empty liveRoles
        GroupEntity unboundDel = groupEntity(6023L, null, "UnboundDel", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6023L, GroupStatus.ACTIVE)).thenReturn(Optional.of(unboundDel));
        when(scrubStore.scrubDeletedGroupFromUsers(6023L, null)).thenReturn(0);
        groupService.deleteGroup(6023L, OPERATOR);
        assertThat(unboundDel.getStatus()).isEqualTo(GroupStatus.DELETED);

        GroupEntity boundRolesNonEmpty = groupEntity(6024L, "kc-live-nonempty", "LiveRoles", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6024L, GroupStatus.ACTIVE)).thenReturn(Optional.of(boundRolesNonEmpty));
        when(keycloakGroupSyncClient.fetchGroupDirectRoles(REALM, "kc-live-nonempty")).thenReturn(Set.of("viewer"));
        assertThat(groupService.getGroup(6024L, OPERATOR).liveRoles()).containsExactly("viewer");

        // Sort explicit desc & blank-entry roles in updateGroupRoles + deleteGroup
        assertThat(groupService.listGroups(null, null, null, 0, 20, "name,desc").content()).isEmpty();
        GroupEntity blankRolesGrp = groupEntity(6025L, "kc-blank-roles", "BlankRoles", false,
                java.util.Arrays.asList(null, " "), 0L);
        when(groupRepository.findByIdAndStatus(6025L, GroupStatus.ACTIVE)).thenReturn(Optional.of(blankRolesGrp));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-blank-roles")).thenReturn(
                new KeycloakGroupGovernanceSnapshot("kc-blank-roles", "BlankRoles", "/BlankRoles",
                        false, false, Set.of(), Set.of(), Set.of(), Map.of()));
        GroupResponse updatedBlank = groupService.updateGroupRoles(
                6025L, new UpdateGroupRolesRequest(0L, List.of("viewer")), OPERATOR);
        assertThat(updatedBlank.desiredRoles()).containsExactly("viewer");
    }

    private static GroupEntity groupEntity(
            Long id, String kcGroupId, String name, boolean protectedGroup, List<String> desiredRoles, Long version) {
        GroupEntity entity = new GroupEntity();
        entity.setId(id);
        entity.setGroupId(kcGroupId);
        entity.setName(name);
        entity.setDescription("desc");
        entity.setOrigin(GroupOrigin.AWGMENT_MANAGED);
        entity.setProtectedGroup(protectedGroup);
        entity.setStatus(GroupStatus.ACTIVE);
        entity.setDesiredRoles(desiredRoles != null ? new ArrayList<>(desiredRoles) : null);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        entity.setOptLockVersion(version);
        return entity;
    }

    private static KeycloakGroupGovernanceSnapshot snapshot(
            String kcGroupId,
            boolean hasSubgroups,
            boolean protectedAttribute,
            Set<String> directRoles,
            Set<String> effectiveRoles,
            Map<String, Set<String>> memberEffectiveRoles) {
        return new KeycloakGroupGovernanceSnapshot(
                kcGroupId,
                "grp",
                "/grp",
                hasSubgroups,
                protectedAttribute,
                directRoles,
                effectiveRoles,
                memberEffectiveRoles.keySet(),
                memberEffectiveRoles
        );
    }
}
