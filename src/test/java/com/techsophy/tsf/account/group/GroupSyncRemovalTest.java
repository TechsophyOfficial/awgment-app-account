package com.techsophy.tsf.account.group;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.group.dto.GroupSyncResponse;
import com.techsophy.tsf.account.keycloak.KeycloakRealmGroupSummary;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Rules for removing groups that disappeared from Keycloak during {@code POST /groups/sync}. */
class GroupSyncRemovalTest {

    private static final CallerPrincipal OPERATOR =
            new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-all"), false);
    private static final Instant FETCHED_AT = Instant.parse("2026-12-09T10:00:00Z");

    private GroupRepository groups;
    private GroupMembershipScrubStore scrubStore;
    private SecurityAuditService audit;
    private GroupPersistenceService persistence;

    @BeforeEach
    void setUp() {
        groups = mock(GroupRepository.class);
        scrubStore = mock(GroupMembershipScrubStore.class);
        audit = mock(SecurityAuditService.class);
        when(groups.saveAndFlush(any(GroupEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        persistence = new GroupPersistenceService(
                groups, scrubStore, mock(OutboxService.class), audit, mock(IdGeneratorImpl.class));
    }

    private static GroupEntity group(long id, String keycloakId) {
        GroupEntity group = new GroupEntity();
        group.setId(id);
        group.setGroupId(keycloakId);
        group.setName("group-" + id);
        group.setOrigin(GroupOrigin.KEYCLOAK_IMPORTED);
        group.setStatus(GroupStatus.ACTIVE);
        group.setSyncStatus(SyncStatus.SYNCED);
        group.setSyncVersion(1L);
        group.setSyncedVersion(1L);
        group.setCreatedAt(FETCHED_AT.minus(1, ChronoUnit.DAYS));
        group.setUpdatedAt(FETCHED_AT.minus(1, ChronoUnit.DAYS));
        return group;
    }

    private static GroupPersistenceService.SyncGroupCandidate stillInKeycloak(String keycloakId) {
        return new GroupPersistenceService.SyncGroupCandidate(
                new KeycloakRealmGroupSummary(keycloakId, "kept", "/kept", false, List.of(), Set.of()), false);
    }

    private GroupSyncResponse sync(List<GroupEntity> existing, List<GroupPersistenceService.SyncGroupCandidate> seen) {
        when(groups.findAll()).thenReturn(existing);
        return persistence.syncGroupsTx(seen, OPERATOR, FETCHED_AT);
    }

    @Test
    void removesAGroupThatIsGoneFromKeycloakAndAuditsIt() {
        GroupEntity kept = group(1, "kc-kept");
        GroupEntity gone = group(2, "kc-gone");

        GroupSyncResponse response = sync(List.of(kept, gone), List.of(stillInKeycloak("kc-kept")));

        assertThat(response.removed()).isEqualTo(1);
        assertThat(gone.getStatus()).isEqualTo(GroupStatus.DELETED);
        assertThat(gone.getSyncStatus()).isEqualTo(SyncStatus.SYNCED);
        assertThat(kept.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        verify(scrubStore).scrubDeletedGroupFromUsers(2L, "kc-gone");
        verify(audit).record(eq("GROUP_SYNC_REMOVE"), eq("GROUP"), eq("2"), eq(AuditOutcome.SUCCESS),
                eq("op-sub"), any(), any());
    }

    @Test
    void neverRemovesProtectedGroups() {
        GroupEntity protectedGone = group(3, "kc-protected");
        protectedGone.setProtectedGroup(true);

        GroupSyncResponse response = sync(List.of(group(1, "kc-kept"), protectedGone), List.of(stillInKeycloak("kc-kept")));

        assertThat(response.removed()).isZero();
        assertThat(protectedGone.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        verify(scrubStore, never()).scrubDeletedGroupFromUsers(any(), any());
    }

    @Test
    void leavesAGroupThatChangedAfterTheKeycloakListWasRead() {
        GroupEntity justSynced = group(4, "kc-new");
        justSynced.setUpdatedAt(FETCHED_AT.plusSeconds(2));
        GroupEntity justCreated = group(5, "kc-new-2");
        justCreated.setCreatedAt(FETCHED_AT.plusSeconds(1));

        GroupSyncResponse response = sync(
                List.of(group(1, "kc-kept"), justSynced, justCreated), List.of(stillInKeycloak("kc-kept")));

        assertThat(response.removed()).isZero();
        assertThat(justSynced.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        assertThat(justCreated.getStatus()).isEqualTo(GroupStatus.ACTIVE);
    }

    @Test
    void doesNotTrustAnEmptyKeycloakAnswerToRemoveEveryGroup() {
        GroupEntity existing = group(6, "kc-any");

        GroupSyncResponse response = sync(List.of(existing), List.of());

        assertThat(response.removed()).isZero();
        assertThat(existing.getStatus()).isEqualTo(GroupStatus.ACTIVE);
    }

    @Test
    void skipsGroupsWithPendingChangesAlreadyDeletedOrNotYetBoundToKeycloak() {
        GroupEntity pending = group(7, "kc-pending");
        pending.setSyncStatus(SyncStatus.PENDING_SYNC);
        GroupEntity alreadyDeleted = group(8, "kc-deleted");
        alreadyDeleted.setStatus(GroupStatus.DELETED);
        GroupEntity unbound = group(9, null);

        GroupSyncResponse response = sync(
                List.of(group(1, "kc-kept"), pending, alreadyDeleted, unbound), List.of(stillInKeycloak("kc-kept")));

        assertThat(response.removed()).isZero();
        assertThat(pending.getStatus()).isEqualTo(GroupStatus.ACTIVE);
        assertThat(unbound.getStatus()).isEqualTo(GroupStatus.ACTIVE);
    }
}
