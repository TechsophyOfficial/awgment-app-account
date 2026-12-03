package com.techsophy.tsf.account.group;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.config.IdGeneratorConfig;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.CoalescedOutboxWorker;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxAggregateType;
import com.techsophy.tsf.account.outbox.OutboxJobType;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxStore;
import com.techsophy.tsf.account.tenant.TenantLookupService;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import org.hibernate.Session;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@DataJpaTest
@Import({
        IdGeneratorConfig.class,
        OutboxProperties.class,
        OutboxStore.class,
        GroupMembershipScrubStore.class
})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@ActiveProfiles("test")
class GroupPersistenceAndOutboxTest {

    @Autowired
    private GroupRepository groupRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private KeycloakOutboxRepository outboxRepository;

    @Autowired
    private OutboxStore outboxStore;

    @Autowired
    private OutboxProperties outboxProperties;

    @Autowired
    private GroupMembershipScrubStore scrubStore;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void cleanUp() {
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        groupRepository.deleteAll();
    }

    @Test
    void shouldPersistGroupEntityEnforceOptimisticLockingAndQueryActiveAndSyncProgress() {
        GroupEntity eng = new GroupEntity();
        eng.setId(idGenerator.nextId().longValue());
        eng.setName("Engineering");
        eng.setDescription("Core engineering team");
        eng.setGroupId("kc-grp-eng");
        eng.setProtectedGroup(false);
        eng.setDesiredRoles(List.of("editor", "viewer"));
        eng.setCreatedBy("operator-sub");
        eng.setUpdatedBy("operator-sub");

        GroupEntity saved = groupRepository.saveAndFlush(eng);
        assertThat(saved.getOrigin()).isEqualTo(GroupOrigin.AWGMENT_MANAGED);
        assertThat(saved.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        assertThat(saved.getSyncVersion()).isEqualTo(1L);
        assertThat(saved.getSyncedVersion()).isZero();
        assertThat(saved.getSyncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);
        assertThat(saved.getOptLockVersion()).isZero();
        assertThat(saved.getCreatedAt()).isNotNull();
        assertThat(saved.getUpdatedAt()).isNotNull();
        assertThat(saved.getDesiredRoles()).containsExactly("editor", "viewer");

        // PrePersist null fallback defaults
        GroupEntity imported = new GroupEntity();
        imported.setId(idGenerator.nextId().longValue());
        imported.setName("Imported-Ops");
        imported.setOrigin(null);
        imported.setStatus(null);
        imported.setSyncVersion(null);
        imported.setSyncedVersion(null);
        imported.setSyncStatus(null);
        GroupEntity savedImported = groupRepository.saveAndFlush(imported);
        assertThat(savedImported.getOrigin()).isEqualTo(GroupOrigin.AWGMENT_MANAGED);
        assertThat(savedImported.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        assertThat(savedImported.getSyncVersion()).isEqualTo(1L);
        assertThat(savedImported.getSyncedVersion()).isZero();
        assertThat(savedImported.getSyncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        // Repository lookups
        assertThat(groupRepository.findByIdAndStatus(saved.getId(), GroupStatus.ACTIVE)).isPresent();
        assertThat(groupRepository.findByIdAndStatus(saved.getId(), GroupStatus.DELETED)).isEmpty();
        assertThat(groupRepository.findByGroupId("kc-grp-eng")).isPresent();
        assertThat(groupRepository.findByGroupIdIn(List.of("kc-grp-eng", "missing"))).hasSize(1);
        assertThat(groupRepository.findByIdInAndStatus(
                List.of(saved.getId(), savedImported.getId()), GroupStatus.ACTIVE)).hasSize(2);
        assertThat(groupRepository.existsActiveByNameIgnoreCase("ENGINEERING")).isTrue();
        assertThat(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("ENGINEERING", saved.getId())).isFalse();
        assertThat(groupRepository.existsActiveByNameIgnoreCaseAndIdNot("ENGINEERING", savedImported.getId())).isTrue();

        // Tombstone group does not block active name check
        savedImported.setStatus(GroupStatus.DELETED);
        groupRepository.saveAndFlush(savedImported);
        assertThat(groupRepository.existsActiveByNameIgnoreCase("imported-ops")).isFalse();

        // @Version optimistic locking conflict
        GroupEntity staleCopy = groupRepository.findById(saved.getId()).orElseThrow();
        saved.setDescription("Updated engineering");
        groupRepository.saveAndFlush(saved);
        staleCopy.setDescription("Stale update");
        assertThatThrownBy(() -> groupRepository.saveAndFlush(staleCopy))
                .isInstanceOf(OptimisticLockingFailureException.class);

        // Sync progress transitions + version fencing + null syncStatus guard
        GroupEntity syncTarget = groupRepository.findById(saved.getId()).orElseThrow();
        syncTarget.setSyncVersion(3L);
        GroupEntity savedTarget = groupRepository.saveAndFlush(syncTarget);

        Instant t1 = Instant.parse("2026-03-01T01:00:00Z");
        assertThat(groupRepository.updateSyncProgress(syncTarget.getId(), null, 2L, SyncStatus.SYNCED, t1))
                .isEqualTo(1);
        GroupEntity partial = groupRepository.findById(syncTarget.getId()).orElseThrow();
        assertThat(partial.getGroupId()).isEqualTo("kc-grp-eng");
        assertThat(partial.getSyncedVersion()).isEqualTo(2L);
        assertThat(partial.getSyncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        assertThat(groupRepository.updateSyncProgress(syncTarget.getId(), "kc-grp-new", 3L, SyncStatus.SYNCED, t1))
                .isEqualTo(1);
        GroupEntity synced = groupRepository.findById(syncTarget.getId()).orElseThrow();
        assertThat(synced.getGroupId()).isEqualTo("kc-grp-new");
        assertThat(synced.getSyncedVersion()).isEqualTo(3L);
        assertThat(synced.getSyncStatus()).isEqualTo(SyncStatus.SYNCED);
        // groupId was already non-null ("kc-grp-eng"), so optLockVersion stayed unchanged
        assertThat(synced.getOptLockVersion()).isEqualTo(savedTarget.getOptLockVersion());

        // P2-4: groupId transitioning null -> non-null in markSyncSucceeded increments optLockVersion
        GroupEntity unboundForBind = new GroupEntity();
        unboundForBind.setId(idGenerator.nextId().longValue());
        unboundForBind.setName("UnboundBind");
        unboundForBind.setGroupId(null);
        unboundForBind.setSyncVersion(1L);
        unboundForBind = groupRepository.saveAndFlush(unboundForBind);
        long verBeforeBind = unboundForBind.getOptLockVersion();
        assertThat(groupRepository.updateSyncProgress(unboundForBind.getId(), "kc-bound-1", 1L, SyncStatus.SYNCED, t1))
                .isEqualTo(1);
        GroupEntity afterBind = groupRepository.findById(unboundForBind.getId()).orElseThrow();
        assertThat(afterBind.getGroupId()).isEqualTo("kc-bound-1");
        assertThat(afterBind.getOptLockVersion()).isEqualTo(verBeforeBind + 1L);

        assertThat(groupRepository.updateSyncProgress(syncTarget.getId(), null, 1L, SyncStatus.SYNCED, t1))
                .isEqualTo(1);
        assertThat(groupRepository.findById(syncTarget.getId()).orElseThrow().getSyncedVersion()).isEqualTo(3L);

        assertThat(groupRepository.updateSyncProgress(syncTarget.getId(), null, 0L, SyncStatus.SYNC_FAILED, t1))
                .isEqualTo(1);
        assertThat(groupRepository.findById(syncTarget.getId()).orElseThrow().getSyncStatus())
                .isEqualTo(SyncStatus.SYNC_FAILED);

        assertThatThrownBy(() -> groupRepository.updateSyncProgress(syncTarget.getId(), null, 0L, null, t1))
                .isInstanceOf(NullPointerException.class);
        assertThat(groupRepository.updateSyncProgress(999_999L, null, 1L, SyncStatus.SYNCED, t1)).isZero();
    }

    @Test
    void userRepositoryFindByKeycloakSubInShouldReturnMatchingUsersOnly() {
        UserEntity u1 = createUser("sub_u1", "kc-sub-1", List.of("101"));
        UserEntity u2 = createUser("sub_u2", "kc-sub-2", List.of("102"));
        createUser("sub_u3", null, null);

        List<UserEntity> found = userRepository.findByKeycloakSubIn(List.of("kc-sub-1", "kc-sub-2", "missing"));
        assertThat(found).extracting(UserEntity::getId).containsExactlyInAnyOrder(u1.getId(), u2.getId());
        assertThat(userRepository.findByKeycloakSubIn(List.of())).isEmpty();
    }

    @Test
    void scrubStoreShouldAtomicallyRemoveGroupIdsAcrossH2AndPostgreSqlBranches() {
        long targetGroupId = idGenerator.nextId().longValue();
        String targetStr = String.valueOf(targetGroupId);
        String kcGroupId = "kc-uuid-target";

        UserEntity bothIdsUser = createUser("scrub_both", "sub-1", List.of(targetStr, "keep-1", kcGroupId));
        UserEntity singleIdUser = createUser("scrub_single", "sub-2", List.of(targetStr));
        UserEntity untouchedUser = createUser("scrub_untouched", "sub-3", List.of("keep-2"));
        UserEntity nullGroupsUser = createUser("scrub_null", "sub-4", null);
        UserEntity emptyGroupsUser = createUser("scrub_empty", "sub-5", List.of());

        assertThat(scrubStore.scrubDeletedGroupFromUsers(null, null)).isZero();
        assertThat(scrubStore.scrubDeletedGroupFromUsers(null, "   ")).isZero();

        int updated = scrubStore.scrubDeletedGroupFromUsers(targetGroupId, kcGroupId);
        assertThat(updated).isEqualTo(2);

        assertThat(userRepository.findById(bothIdsUser.getId()).orElseThrow().getDesiredGroups())
                .containsExactly("keep-1");
        assertThat(userRepository.findById(singleIdUser.getId()).orElseThrow().getDesiredGroups())
                .isEmpty();
        assertThat(userRepository.findById(untouchedUser.getId()).orElseThrow().getDesiredGroups())
                .containsExactly("keep-2");
        assertThat(userRepository.findById(nullGroupsUser.getId()).orElseThrow().getDesiredGroups())
                .isNull();
        assertThat(userRepository.findById(emptyGroupsUser.getId()).orElseThrow().getDesiredGroups())
                .isEmpty();

        // PostgreSQL native branch (GIN-indexed @> jsonb_build_array without bare '?' operator)
        EntityManager mockPgEm = mock(EntityManager.class);
        Session mockPgSession = mock(Session.class);
        when(mockPgEm.unwrap(Session.class)).thenReturn(mockPgSession);
        when(mockPgSession.doReturningWork(any())).thenReturn("PostgreSQL");
        Query nativeUpdate = mock(Query.class);
        when(nativeUpdate.setParameter(anyString(), any())).thenReturn(nativeUpdate);
        when(nativeUpdate.executeUpdate()).thenReturn(3);
        when(mockPgEm.createNativeQuery(anyString())).thenReturn(nativeUpdate);

        GroupMembershipScrubStore pgScrubStore = new GroupMembershipScrubStore(mockPgEm);
        assertThat(pgScrubStore.scrubDeletedGroupFromUsers(42L, "kc-42")).isEqualTo(3);
        assertThat(pgScrubStore.scrubDeletedGroupFromUsers(42L, null)).isEqualTo(3);
        assertThat(pgScrubStore.scrubDeletedGroupFromUsers(42L, "42")).isEqualTo(3);
        assertThat(pgScrubStore.scrubDeletedGroupFromUsers(null, "kc-only")).isEqualTo(3);

        ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
        verify(mockPgEm, org.mockito.Mockito.times(4)).createNativeQuery(sqlCaptor.capture());
        for (String sql : sqlCaptor.getAllValues()) {
            assertThat(sql).contains("@> jsonb_build_array").doesNotContain("?");
        }

        // P1-3: findNonRejectedUsersByDesiredGroups (H2 + PG GIN query, excluding REJECTED)
        UserEntity activeMember = createUser("pend_active", null, List.of("grp-a", "grp-other"));
        UserEntity disabledMember = createUser("pend_disabled", "sub-dis", List.of("grp-b"));
        disabledMember.setStatus(UserStatus.DISABLED);
        userRepository.saveAndFlush(disabledMember);
        UserEntity rejectedMember = createUser("pend_rejected", "sub-rej", List.of("grp-a"));
        rejectedMember.setStatus(UserStatus.REJECTED);
        userRepository.saveAndFlush(rejectedMember);

        List<UserEntity> foundMembers = scrubStore.findNonRejectedUsersByDesiredGroups(List.of("grp-a", "grp-b"));
        assertThat(foundMembers).extracting(UserEntity::getId)
                .containsExactlyInAnyOrder(activeMember.getId(), disabledMember.getId())
                .doesNotContain(rejectedMember.getId());
        assertThat(scrubStore.findNonRejectedUsersByDesiredGroups(null)).isEmpty();
        assertThat(scrubStore.findNonRejectedUsersByDesiredGroups(List.of())).isEmpty();
        assertThat(scrubStore.findNonRejectedUsersByDesiredGroups(java.util.Arrays.asList(null, "  "))).isEmpty();

        // H2 branch with desired=[] and null entry inside desiredGroups
        UserEntity emptyDesired = createUser("pend_empty", "sub-empty", List.of());
        UserEntity nullEntryDesired = createUser("pend_null_entry", "sub-ne", java.util.Arrays.asList(null, "grp-c"));
        assertThat(scrubStore.findNonRejectedUsersByDesiredGroups(List.of("grp-c")))
                .extracting(UserEntity::getId)
                .containsExactly(nullEntryDesired.getId())
                .doesNotContain(emptyDesired.getId());

        when(mockPgEm.createNativeQuery(anyString(), eq(UserEntity.class))).thenReturn(nativeUpdate);
        UserEntity pgNullIdUser = new UserEntity();
        when(nativeUpdate.getResultList())
                .thenReturn(java.util.Arrays.asList(null, pgNullIdUser, activeMember))
                .thenReturn(null);
        List<String> largeBatch = new java.util.ArrayList<>(105);
        for (int i = 0; i < 105; i++) {
            largeBatch.add("grp-batch-" + i);
        }
        List<UserEntity> pgFound = pgScrubStore.findNonRejectedUsersByDesiredGroups(largeBatch);
        assertThat(pgFound).containsExactly(activeMember);
        ArgumentCaptor<String> lookupSqlCaptor = ArgumentCaptor.forClass(String.class);
        verify(mockPgEm, org.mockito.Mockito.times(2)).createNativeQuery(lookupSqlCaptor.capture(), eq(UserEntity.class));
        assertThat(lookupSqlCaptor.getValue())
                .contains("@> jsonb_build_array")
                .contains("status <> 'REJECTED'")
                .doesNotContain("?");
    }

    @Test
    void outboxStoreAndServiceShouldCoalesceGroupReconcileAndPropagateSyncProgress() {
        GroupEntity group = new GroupEntity();
        group.setId(idGenerator.nextId().longValue());
        group.setName("Platform-Ops");
        group.setStatus(GroupStatus.ACTIVE);
        group.setSyncVersion(1L);
        group = groupRepository.saveAndFlush(group);

        CoalescedOutboxWorker worker = mock(CoalescedOutboxWorker.class);
        OutboxService outboxService = new OutboxService(
                outboxStore, worker, outboxProperties, (ObjectProvider<TenantLookupService>) null);

        outboxService.enqueueGroupReconcile(group.getId(), 1L);
        outboxService.enqueueGroupReconcile(group.getId(), 2L);
        outboxService.enqueueGroupReconcile(group.getId(), 1L);
        outboxService.shutdown();

        List<KeycloakOutboxEventEntity> rows = outboxRepository.findAll();
        assertThat(rows).hasSize(1);
        KeycloakOutboxEventEntity row = rows.getFirst();
        assertThat(row.getJobType()).isEqualTo(OutboxJobType.RECONCILE_GROUP);
        assertThat(row.getAggregateType()).isEqualTo(OutboxAggregateType.GROUP);
        assertThat(row.getAggregateId()).isEqualTo(group.getId());
        assertThat(row.getTargetVersion()).isEqualTo(2L);
        assertThat(row.getStatus()).isEqualTo(OutboxStatus.PENDING);

        group.setSyncVersion(2L);
        group = groupRepository.saveAndFlush(group);

        ClaimedOutboxJob claim = outboxStore.claimNextJobs(10, Duration.ofSeconds(60), "grp-w").getFirst();
        assertThat(claim.event().getJobType()).isEqualTo(OutboxJobType.RECONCILE_GROUP);

        // Concurrent mutation while IN_PROGRESS sets dirty=true
        group.setSyncVersion(3L);
        group = groupRepository.saveAndFlush(group);
        outboxStore.upsertGroupReconcile(group.getId(), 3L);

        CasCompletionResult dirtyResult = outboxStore.completeReconcileWithCas(
                claim.event().getId(),
                claim.event().getLeaseToken(),
                group.getId(),
                OutboxAggregateType.GROUP,
                2L,
                "kc-group-uuid-1",
                false,
                false
        );
        assertThat(dirtyResult.casUpdated()).isTrue();
        assertThat(dirtyResult.reQueuedBecauseDirty()).isTrue();

        GroupEntity partiallySynced = groupRepository.findById(group.getId()).orElseThrow();
        assertThat(partiallySynced.getGroupId()).isEqualTo("kc-group-uuid-1");
        assertThat(partiallySynced.getSyncedVersion()).isEqualTo(2L);
        assertThat(partiallySynced.getSyncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        // Next claim completes v3 -> SYNCED
        ClaimedOutboxJob claim2 = outboxStore.claimNextJobs(10, Duration.ofSeconds(60), "grp-w").getFirst();
        CasCompletionResult cleanResult = outboxStore.completeReconcileWithCas(
                claim2.event().getId(),
                claim2.event().getLeaseToken(),
                group.getId(),
                OutboxAggregateType.GROUP,
                3L,
                "kc-group-uuid-1",
                false,
                false
        );
        assertThat(cleanResult.casUpdated()).isTrue();
        assertThat(cleanResult.reQueuedBecauseDirty()).isFalse();
        GroupEntity fullySynced = groupRepository.findById(group.getId()).orElseThrow();
        assertThat(fullySynced.getSyncedVersion()).isEqualTo(3L);
        assertThat(fullySynced.getSyncStatus()).isEqualTo(SyncStatus.SYNCED);

        // Permanent failure sets SYNC_FAILED, and resetFailedForRetry restores PENDING_SYNC
        group = groupRepository.findById(group.getId()).orElseThrow();
        group.setSyncVersion(4L);
        group.setSyncStatus(SyncStatus.PENDING_SYNC);
        group = groupRepository.saveAndFlush(group);
        outboxStore.upsertGroupReconcile(group.getId(), 4L);

        outboxProperties.setMaxRetries(1);
        try {
            ClaimedOutboxJob failClaim = outboxStore.claimNextJobs(10, Duration.ofSeconds(60), "grp-w").getFirst();
            assertThat(outboxStore.markRetryOrFailedWithCas(
                    failClaim.event().getId(),
                    failClaim.event().getLeaseToken(),
                    group.getId(),
                    OutboxAggregateType.GROUP,
                    OutboxJobType.RECONCILE_GROUP,
                    "KC unreachable"
            )).isTrue();
        } finally {
            outboxProperties.setMaxRetries(5);
        }

        GroupEntity failedGroup = groupRepository.findById(group.getId()).orElseThrow();
        assertThat(failedGroup.getSyncStatus()).isEqualTo(SyncStatus.SYNC_FAILED);

        KeycloakOutboxEventEntity reset = outboxStore.resetFailedForRetry(row.getId());
        assertThat(reset.getStatus()).isEqualTo(OutboxStatus.PENDING);
        assertThat(groupRepository.findById(group.getId()).orElseThrow().getSyncStatus())
                .isEqualTo(SyncStatus.PENDING_SYNC);
    }

    @Test
    void v5AndV6FlywayMigrationsShouldDeclareTpGroupConstraintsAndConcurrentGinIndex() throws Exception {
        ClassPathResource v5 = new ClassPathResource("db/migration/tenant/V5__create_tp_group.sql");
        assertThat(v5.exists()).isTrue();
        String v5Sql = v5.getContentAsString(StandardCharsets.UTF_8);
        assertThat(v5Sql).contains("CREATE TABLE IF NOT EXISTS tp_group")
                .contains("origin")
                .contains("'AWGMENT_MANAGED', 'KEYCLOAK_IMPORTED'")
                .contains("protected_group")
                .contains("'ACTIVE', 'DELETED'")
                .contains("desired_roles")
                .contains("uq_tp_group_active_name")
                .contains("uq_tp_group_keycloak_id")
                .contains("idx_tp_group_status_created_at")
                .contains("idx_tp_group_name_lower_pattern")
                .doesNotContain("idx_tp_user_desired_groups_gin");

        ClassPathResource v6 = new ClassPathResource("db/migration/tenant/V6__create_tp_user_desired_groups_gin.sql");
        assertThat(v6.exists()).isTrue();
        String v6Sql = v6.getContentAsString(StandardCharsets.UTF_8);
        assertThat(v6Sql).contains("-- flyway:executeInTransaction=false")
                .contains("CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tp_user_desired_groups_gin")
                .contains("ON tp_user USING GIN (desired_groups)")
                .contains("WHERE desired_groups IS NOT NULL");
    }

    private UserEntity createUser(String userName, String keycloakSub, List<String> desiredGroups) {
        UserEntity user = new UserEntity();
        user.setId(idGenerator.nextId().longValue());
        user.setKeycloakSub(keycloakSub);
        user.setUserName(userName);
        user.setEmailId(userName + "@" + "acme.invalid");
        user.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        user.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        user.setStatus(UserStatus.ACTIVE);
        user.setDesiredGroups(desiredGroups);
        user.setSyncVersion(1L);
        user.setSyncedVersion(0L);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        return userRepository.saveAndFlush(user);
    }
}
