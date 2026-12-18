package com.techsophy.tsf.account.outbox;

import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SingleUserReconcileCoordinatorTest {

    private OutboxService outboxService;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private UserRepository userRepository;
    private SingleUserReconcileCoordinator coordinator;

    @BeforeEach
    void setUp() {
        outboxService = mock(OutboxService.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        userRepository = mock(UserRepository.class);
        coordinator = new SingleUserReconcileCoordinator(outboxService, keycloakUserSyncClient, userRepository);
    }

    @Test
    void shouldIgnoreNullUserOrBlankPublicTenantAndHandleBusyLeaseAndDispatchFailure() {
        UserEntity user = user(101L, "kc-101", IdentitySource.KEYCLOAK_LOCAL, 1L);
        coordinator.reconcileSingleUserOrDeferAsync(null, "acme", true);
        coordinator.reconcileSingleUserOrDeferAsync(user, null, true);
        coordinator.reconcileSingleUserOrDeferAsync(user, "   ", true);
        coordinator.reconcileSingleUserOrDeferAsync(user, "public", true);
        verifyNoInteractions(outboxService, keycloakUserSyncClient);

        when(outboxService.claimUserReconcileLease(101L)).thenReturn(Optional.empty());
        coordinator.reconcileSingleUserOrDeferAsync(user, "acme", false);
        verify(outboxService, never()).dispatchPendingBatchAsync(anyString(), anyInt());

        doThrow(new RuntimeException("queue busy")).when(outboxService).dispatchPendingBatchAsync("acme", 1);
        coordinator.reconcileSingleUserOrDeferAsync(user, "acme", true);
        verify(outboxService).dispatchPendingBatchAsync("acme", 1);
    }

    @Test
    void shouldShortCircuitUnboundExternalUserWithoutKeycloakCallAndPropagateDirtyRequeue() {
        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity job = new KeycloakOutboxEventEntity();
        job.setId(77L);
        job.setLeaseToken(lease);

        UserEntity nullSubExt = user(201L, null, IdentitySource.EXTERNAL_IDP, null);
        when(outboxService.claimUserReconcileLease(201L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(job, true)));
        when(userRepository.findById(201L)).thenReturn(Optional.of(nullSubExt));
        when(outboxService.completeUserReconcileWithCas(77L, lease, 201L, 1L, null, true, false))
                .thenReturn(new CasCompletionResult(false, true))
                .thenReturn(new CasCompletionResult(true, false))
                .thenReturn(new CasCompletionResult(true, true));

        coordinator.reconcileSingleUserOrDeferAsync(nullSubExt, "acme", false);
        coordinator.reconcileSingleUserOrDeferAsync(nullSubExt, "acme", false);
        verify(outboxService, never()).dispatchPendingBatchAsync(anyString(), anyInt());

        UserEntity blankSubExt = user(201L, "   ", IdentitySource.EXTERNAL_IDP, 3L);
        when(userRepository.findById(201L)).thenReturn(Optional.of(blankSubExt));
        when(outboxService.completeUserReconcileWithCas(77L, lease, 201L, 3L, null, true, false))
                .thenReturn(new CasCompletionResult(true, true));

        coordinator.reconcileSingleUserOrDeferAsync(blankSubExt, "acme", false);
        verify(outboxService).dispatchPendingBatchAsync("acme", 1);
        verifyNoInteractions(keycloakUserSyncClient);
    }

    @Test
    void shouldNeverRecreateAnErasedUserInKeycloak() {
        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity job = new KeycloakOutboxEventEntity();
        job.setId(78L);
        job.setLeaseToken(lease);
        UserEntity erased = user(202L, null, IdentitySource.KEYCLOAK_LOCAL, 5L);
        erased.setStatus(UserStatus.ERASED);
        when(outboxService.claimUserReconcileLease(202L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(job, false)));
        when(userRepository.findById(202L)).thenReturn(Optional.of(erased));
        when(outboxService.cancelJobWithCas(eq(78L), eq(lease), anyString())).thenReturn(true);

        coordinator.reconcileSingleUserOrDeferAsync(erased, "acme", false);

        // cancelled, not completed: a completion would re-queue a job whose target version is ahead of the user
        verify(outboxService).cancelJobWithCas(eq(78L), eq(lease), anyString());
        verify(outboxService, never()).completeUserReconcileWithCas(
                anyLong(), any(), anyLong(), anyLong(), any(), anyBoolean(), anyBoolean());
        verifyNoInteractions(keycloakUserSyncClient);
    }

    @Test
    void shouldHandleReconcileSuccessWithoutDirtyRequeue() {
        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity job = new KeycloakOutboxEventEntity();
        job.setId(88L);
        job.setLeaseToken(lease);

        UserEntity localUser = user(301L, "kc-301", IdentitySource.KEYCLOAK_LOCAL, 2L);
        when(outboxService.claimUserReconcileLease(301L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(job, false)));
        when(userRepository.findById(301L)).thenReturn(Optional.of(localUser));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-301", false));
        when(outboxService.completeUserReconcileWithCas(88L, lease, 301L, 2L, "kc-301", false, false))
                .thenReturn(new CasCompletionResult(false, true));

        coordinator.reconcileSingleUserOrDeferAsync(localUser, "acme", false);
        verify(outboxService, never()).dispatchPendingBatchAsync(anyString(), anyInt());
    }

    private static UserEntity user(Long id, String keycloakSub, IdentitySource source, Long syncVersion) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName("user." + id);
        entity.setEmailId("user." + id + "@" + "acme.invalid");
        entity.setStatus(UserStatus.ACTIVE);
        entity.setIdentitySource(source);
        entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        entity.setSyncStatus(SyncStatus.PENDING_SYNC);
        entity.setSyncVersion(syncVersion);
        return entity;
    }
}
