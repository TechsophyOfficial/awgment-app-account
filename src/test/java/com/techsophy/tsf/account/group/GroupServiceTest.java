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
                scrubStore,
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
    void deleteGroupShouldRetryWhenTheSyncChangedTheGroupMidDeleteAndThenSucceed() {
        GroupEntity before = groupEntity(6010L, "kc-new", "New", false, List.of(), 0L);
        GroupEntity after = groupEntity(6010L, "kc-new", "New", false, List.of(), 1L);
        // attempt 1: read v0, then the sync bumps it to v1 before the delete transaction; attempt 2 sees v1 throughout
        when(groupRepository.findByIdAndStatus(6010L, GroupStatus.ACTIVE))
                .thenReturn(Optional.of(before), Optional.of(after), Optional.of(after), Optional.of(after));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-new"))
                .thenReturn(snapshot("kc-new", false, false, Set.of(), Set.of(), Map.of()));
        when(scrubStore.scrubDeletedGroupFromUsers(6010L, "kc-new")).thenReturn(0);

        groupService.deleteGroup(6010L, OPERATOR);

        assertThat(after.getStatus()).isEqualTo(GroupStatus.DELETED);
    }

    @Test
    void deleteGroupThatLosesARaceEndsAsNotFoundNotConflict() {
        GroupEntity before = groupEntity(6011L, "kc-race", "Race", false, List.of(), 0L);
        GroupEntity changed = groupEntity(6011L, "kc-race", "Race", false, List.of(), 1L);
        // attempt 1 conflicts; by attempt 2 the winner has deleted it, so it is no longer active
        when(groupRepository.findByIdAndStatus(6011L, GroupStatus.ACTIVE))
                .thenReturn(Optional.of(before), Optional.of(changed), Optional.empty());
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-race"))
                .thenReturn(snapshot("kc-race", false, false, Set.of(), Set.of(), Map.of()));

        assertThatThrownBy(() -> groupService.deleteGroup(6011L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);
    }

    @Test
    void deleteGroupGivesUpWithConflictAfterThreeAttempts() {
        when(groupRepository.findByIdAndStatus(6012L, GroupStatus.ACTIVE)).thenAnswer(inv -> Optional.of(
                groupEntity(6012L, "kc-busy", "Busy", false, List.of(), System.nanoTime() % 1_000_000L)));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-busy"))
                .thenReturn(snapshot("kc-busy", false, false, Set.of(), Set.of(), Map.of()));

        assertThatThrownBy(() -> groupService.deleteGroup(6012L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);
        verify(groupRepository, org.mockito.Mockito.times(6)).findByIdAndStatus(6012L, GroupStatus.ACTIVE);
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
        assertThat(groupService.syncGroups(OPERATOR)).isEqualTo(new GroupSyncResponse(0, 0, 0, 0, 0));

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
        // An empty Keycloak answer is not trusted to remove groups.
        assertThat(groupService.syncGroups(OPERATOR)).isEqualTo(new GroupSyncResponse(0, 0, 0, 0, 0));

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
                OPERATOR,
                java.time.Instant.now()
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

    @Test
    void p1_3_p2_1_p2_3_p2_4_p3_4_shouldEnforcePendingMembersAncestorRolesDirtyCheckGroupIdToctouAndSafeNames() {
        // P1-3 (a): Pending RECONCILE_USER (not yet in KC) with desiredRoles=[awgment-account-admin] blocks update/roles/delete
        GroupEntity targetGrp = groupEntity(6101L, "kc-grp-6101", "TargetGrp", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6101L, GroupStatus.ACTIVE)).thenReturn(Optional.of(targetGrp));
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-grp-6101")).thenReturn(
                new KeycloakGroupGovernanceSnapshot(
                        "kc-grp-6101", "TargetGrp", "/TargetGrp", false, false,
                        Set.of("viewer"), Set.of("viewer"), Set.of(),
                        Set.of("viewer"), Set.of("kc-grp-6101", "kc-desc-6101"),
                        Set.of(), Map.of()
                )
        );
        UserEntity pendingReconcileAdmin = new UserEntity();
        pendingReconcileAdmin.setId(9001L);
        pendingReconcileAdmin.setKeycloakSub("sub-pending-reconcile");
        pendingReconcileAdmin.setStatus(UserStatus.ACTIVE);
        pendingReconcileAdmin.setDesiredRoles(List.of("awgment-account-admin"));
        pendingReconcileAdmin.setDesiredGroups(List.of("kc-desc-6101"));
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection()))
                .thenReturn(List.of(pendingReconcileAdmin));

        assertThatThrownBy(() -> groupService.updateGroup(
                6101L, new UpdateGroupRequest("Renamed", null, 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);
        assertThatThrownBy(() -> groupService.deleteGroup(6101L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // P1-3 (b): Pre-staged EXTERNAL_IDP Tier 1 admin (keycloakSub == null) holding a Tier 1 group in desiredGroups
        UserEntity preStagedExternal = new UserEntity();
        preStagedExternal.setId(9002L);
        preStagedExternal.setKeycloakSub(null);
        preStagedExternal.setStatus(UserStatus.ACTIVE);
        preStagedExternal.setDesiredRoles(List.of("awgment-user"));
        preStagedExternal.setDesiredGroups(List.of("kc-grp-6101", "kc-tier1-other"));
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection()))
                .thenReturn(List.of(preStagedExternal));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors(eq(REALM), anyCollection()))
                .thenReturn(Map.of(
                        "kc-grp-6101", new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                                "kc-grp-6101", "TargetGrp", "/TargetGrp", List.of(), Set.of("viewer"), Set.of("viewer")),
                        "kc-tier1-other", new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                                "kc-tier1-other", "Sec", "/Sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin"))
                ));

        assertThatThrownBy(() -> groupService.updateGroupRoles(
                6101L, new UpdateGroupRolesRequest(0L, List.of("editor")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED);

        // P2-1: Ancestor holds Tier 2 unowned role (awgment-acl-read) & Tier 1 role, while child direct roles are [viewer].
        // Operator updating child to [viewer, editor] must SUCCEED (inherited ancestor roles are NOT treated as removed)!
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection())).thenReturn(List.of());
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-grp-6101")).thenReturn(
                new KeycloakGroupGovernanceSnapshot(
                        "kc-grp-6101", "ChildGrp", "/Parent/ChildGrp", false, false,
                        Set.of("viewer"), Set.of("viewer"),
                        Set.of("awgment-acl-read", "awgment-account-admin"),
                        Set.of("viewer", "awgment-acl-read", "awgment-account-admin"),
                        Set.of("kc-grp-6101"),
                        Set.of("op-sub-1"),
                        Map.of("op-sub-1", Set.of("awgment-account-all"))
                )
        );
        GroupResponse childRoleUpdate = groupService.updateGroupRoles(
                6101L, new UpdateGroupRolesRequest(0L, List.of("viewer", "editor")), OPERATOR);
        assertThat(childRoleUpdate.desiredRoles()).containsExactly("viewer", "editor");

        // P2-3: Unchanged KEYCLOAK_IMPORTED group is NOT saved or counted in updated on POST /groups/sync
        GroupEntity unchangedImported = groupEntity(6102L, "kc-imp-same", "SameName", false, List.of("viewer", "editor"), 0L);
        unchangedImported.setOrigin(GroupOrigin.KEYCLOAK_IMPORTED);
        unchangedImported.setSyncStatus(SyncStatus.SYNCED);
        when(groupRepository.findAll()).thenReturn(List.of(unchangedImported));
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(List.of(
                new KeycloakRealmGroupSummary("kc-imp-same", "SameName", "/SameName",
                        false, List.of("editor", "viewer"), Set.of("editor", "viewer"))
        ));
        org.mockito.Mockito.clearInvocations(groupRepository);
        GroupSyncResponse unchangedSync = groupService.syncGroups(OPERATOR);
        assertThat(unchangedSync.updated()).isZero();
        verify(groupRepository, never()).saveAndFlush(any(GroupEntity.class));

        // P3-4: Control chars stripped & surrogate pair preserved safely within 100 chars
        when(groupRepository.findAll()).thenReturn(List.of());
        String emojiPrefix = "A".repeat(99) + "\uD83D\uDE80";
        when(keycloakGroupSyncClient.fetchAllRealmGroups(REALM)).thenReturn(List.of(
                new KeycloakRealmGroupSummary("kc-ctrl", "Team\u0000\n\rAlpha", "/TeamAlpha",
                        false, List.of(), Set.of()),
                new KeycloakRealmGroupSummary("kc-surr", emojiPrefix, "/Emoji",
                        false, List.of(), Set.of())
        ));
        GroupSyncResponse sanitizeSync = groupService.syncGroups(OPERATOR);
        assertThat(sanitizeSync.created()).isEqualTo(2);
        ArgumentCaptor<GroupEntity> syncCaptor = ArgumentCaptor.forClass(GroupEntity.class);
        verify(groupRepository, org.mockito.Mockito.times(2)).saveAndFlush(syncCaptor.capture());
        List<GroupEntity> createdSynced = syncCaptor.getAllValues();
        assertThat(createdSynced.get(0).getName()).isEqualTo("TeamAlpha");
        assertThat(createdSynced.get(1).getName()).isEqualTo("A".repeat(99));
        assertThat(Character.isHighSurrogate(createdSynced.get(1).getName().charAt(98))).isFalse();

        // P2-4: groupId null -> kcUuid TOCTOU between pre-TX load and TX commit throws 409 CONCURRENT_MODIFICATION
        GroupEntity preTxUnbound = groupEntity(6103L, null, "RaceBind", false, List.of(), 0L);
        GroupEntity txNowBound = groupEntity(6103L, "kc-bound-now", "RaceBind", false, List.of(), 0L);
        when(groupRepository.findByIdAndStatus(6103L, GroupStatus.ACTIVE))
                .thenReturn(Optional.of(preTxUnbound))
                .thenReturn(Optional.of(txNowBound));
        assertThatThrownBy(() -> groupService.updateGroup(6103L, new UpdateGroupRequest("NewName", null, 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        // delete retries a conflict, so the binding must keep changing between the two reads of every attempt
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        when(groupRepository.findByIdAndStatus(6103L, GroupStatus.ACTIVE))
                .thenAnswer(inv -> Optional.of(reads.getAndIncrement() % 2 == 0 ? preTxUnbound : txNowBound));
        assertThatThrownBy(() -> groupService.deleteGroup(6103L, OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        when(groupRepository.findByIdAndStatus(6103L, GroupStatus.ACTIVE))
                .thenReturn(Optional.of(preTxUnbound))
                .thenReturn(Optional.of(txNowBound));
        assertThatThrownBy(() -> groupService.updateGroupRoles(6103L, new UpdateGroupRolesRequest(0L, List.of("viewer")), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        // Additional GroupService edge branches: null memberEffectiveRoles, REJECTED/null-id users,
        // inspectGroupsWithAncestors returning empty (falling back to inspectGroupWithAncestors), ObjectProvider ctor
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<GroupMembershipScrubStore> scrubProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(scrubProvider.getIfAvailable()).thenReturn(scrubStore);
        GroupService autowiredCtorSvc = new GroupService(
                groupRepository, userRepository, scrubProvider,
                new GroupPersistenceService(groupRepository, scrubStore, outboxService, securityAuditService, idGenerator),
                new RoleGovernancePolicy((r, roles) -> Set.copyOf(roles)),
                keycloakGroupSyncClient, keycloakUserSyncClient, outboxService);

        GroupEntity edgeMemberGrp = groupEntity(6104L, "kc-edge-m", "EdgeM", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6104L, GroupStatus.ACTIVE)).thenReturn(Optional.of(edgeMemberGrp));
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("EdgeM", 6104L)).thenReturn(false);
        when(keycloakGroupSyncClient.inspectGroupGovernance(REALM, "kc-edge-m")).thenReturn(
                new KeycloakGroupGovernanceSnapshot(
                        "kc-edge-m", "EdgeM", "/EdgeM", false, false,
                        Set.of(), Set.of(), Set.of(), Set.of(), Set.of("kc-edge-m"),
                        Set.of("sub-ok"), null)
        );
        UserEntity rejectedDbUser = new UserEntity();
        rejectedDbUser.setId(9101L);
        rejectedDbUser.setKeycloakSub("sub-rej");
        rejectedDbUser.setStatus(UserStatus.REJECTED);
        rejectedDbUser.setDesiredRoles(List.of("awgment-account-admin"));
        UserEntity nullIdBlankSub = new UserEntity();
        nullIdBlankSub.setId(null);
        nullIdBlankSub.setKeycloakSub("  ");
        UserEntity fallbackGroupUser = new UserEntity();
        fallbackGroupUser.setId(9102L);
        fallbackGroupUser.setKeycloakSub(null);
        fallbackGroupUser.setStatus(UserStatus.ACTIVE);
        fallbackGroupUser.setDesiredGroups(java.util.Arrays.asList(null, " ", "6104", "kc-fb-1", "kc-fb-null"));
        when(userRepository.findByKeycloakSubIn(anyCollection())).thenReturn(null);
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection()))
                .thenReturn(java.util.Arrays.asList(null, rejectedDbUser, nullIdBlankSub, fallbackGroupUser));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors(eq(REALM), anyCollection())).thenReturn(Map.of());
        when(keycloakUserSyncClient.inspectGroupWithAncestors(REALM, "kc-fb-1"))
                .thenReturn(new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                        "kc-fb-1", "fb", "/fb", List.of(), Set.of("viewer"), Set.of("viewer")));
        when(keycloakUserSyncClient.inspectGroupWithAncestors(REALM, "kc-fb-null")).thenReturn(null);

        assertThat(autowiredCtorSvc.updateGroup(6104L, new UpdateGroupRequest("EdgeM", null, 0L), OPERATOR).name())
                .isEqualTo("EdgeM");

        // Unsynced group (kcSnapshot == null) with pending user referencing its numeric id
        GroupEntity unsyncedSelf = groupEntity(6105L, null, "UnsyncedSelf", false, List.of("viewer"), 0L);
        when(groupRepository.findByIdAndStatus(6105L, GroupStatus.ACTIVE)).thenReturn(Optional.of(unsyncedSelf));
        when(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("UnsyncedSelf", 6105L)).thenReturn(false);
        UserEntity pendingNumericUser = new UserEntity();
        pendingNumericUser.setId(9103L);
        pendingNumericUser.setKeycloakSub(null);
        pendingNumericUser.setStatus(UserStatus.ACTIVE);
        pendingNumericUser.setDesiredGroups(List.of("6105"));
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection()))
                .thenReturn(List.of(pendingNumericUser));
        assertThat(autowiredCtorSvc.updateGroup(6105L, new UpdateGroupRequest("UnsyncedSelf", null, 0L), OPERATOR).name())
                .isEqualTo("UnsyncedSelf");

        // Validation branches: blank subject and bad sort format
        assertThatThrownBy(() -> autowiredCtorSvc.createGroup(
                new CreateGroupRequest("G", null),
                new CallerPrincipal("  ", "acme", Set.of("awgment-account-all"), false)))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);
        assertThatThrownBy(() -> autowiredCtorSvc.listGroups(null, null, null, 0, 20, "name,asc,extra"))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        when(scrubStore.findNonRejectedUsersByDesiredGroups(anyCollection())).thenReturn(List.of(fallbackGroupUser));

        // When batch inspectGroupsWithAncestors throws 404 for a stale/missing desired_groups ID, fallback skips 404
        // while still failing closed on 502 UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(keycloakUserSyncClient.inspectGroupsWithAncestors(eq(REALM), anyCollection()))
                .thenThrow(new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "missing group"));
        when(keycloakUserSyncClient.inspectGroupWithAncestors(REALM, "kc-fb-null"))
                .thenThrow(new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "missing"));
        assertThat(autowiredCtorSvc.updateGroup(6104L, new UpdateGroupRequest("EdgeM", null, 0L), OPERATOR).name())
                .isEqualTo("EdgeM");

        when(keycloakUserSyncClient.inspectGroupsWithAncestors(eq(REALM), anyCollection()))
                .thenThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "kc down"));
        assertThatThrownBy(() -> autowiredCtorSvc.updateGroup(
                6104L, new UpdateGroupRequest("EdgeM", null, 0L), OPERATOR))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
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
