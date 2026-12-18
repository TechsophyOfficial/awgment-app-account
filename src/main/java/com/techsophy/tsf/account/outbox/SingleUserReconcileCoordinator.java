package com.techsophy.tsf.account.outbox;

import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

/**
 * Coordinates single-user outbox-lease-serialized synchronous Keycloak reconciliation outside
 * database transactions, scheduling asynchronous outbox catch-up only on dirty requeue or lease
 * contention so HTTP threads never block draining unrelated tenant batches.
 */
@Slf4j
@Component
public class SingleUserReconcileCoordinator {

    private final OutboxService outboxService;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final UserRepository userRepository;

    public SingleUserReconcileCoordinator(
            OutboxService outboxService,
            KeycloakUserSyncClient keycloakUserSyncClient,
            UserRepository userRepository) {
        this.outboxService = outboxService;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.userRepository = userRepository;
    }

    public void reconcileSingleUserOrDeferAsync(
            UserEntity userSnapshot,
            String tenantRealm,
            boolean dispatchAsyncWhenLeaseBusy) {
        if (userSnapshot == null || tenantRealm == null || tenantRealm.isBlank() || "public".equals(tenantRealm)) {
            return;
        }
        Optional<ClaimedOutboxJob> claimedOpt = claimUserReconcileLeaseSafely(userSnapshot.getId(), tenantRealm);
        if (claimedOpt.isEmpty()) {
            if (dispatchAsyncWhenLeaseBusy) {
                dispatchAsyncSafely(tenantRealm);
            }
            return;
        }

        ClaimedOutboxJob claimed = claimedOpt.get();
        KeycloakOutboxEventEntity job = claimed.event();
        UserEntity latest = userRepository.findById(userSnapshot.getId()).orElse(userSnapshot);
        if (latest.getStatus() == UserStatus.ERASED) {
            // An erased user must never be re-created in Keycloak. Cancel rather than complete: a completion would
            // re-queue the job forever whenever its target version is ahead of the (frozen) user version.
            outboxService.cancelJobWithCas(job.getId(), job.getLeaseToken(), "User has been erased.");
            return;
        }
        if (latest.getIdentitySource() == IdentitySource.EXTERNAL_IDP
                && (latest.getKeycloakSub() == null || latest.getKeycloakSub().isBlank())) {
            CasCompletionResult unboundCompletion = outboxService.completeUserReconcileWithCas(
                    job.getId(),
                    job.getLeaseToken(),
                    latest.getId(),
                    latest.getSyncVersion() != null ? latest.getSyncVersion() : 1L,
                    null,
                    claimed.wasReclaimed(),
                    false
            );
            if (unboundCompletion.casUpdated() && unboundCompletion.reQueuedBecauseDirty()) {
                dispatchAsyncSafely(tenantRealm);
            }
            return;
        }

        UserReconcilePayload payload = UserReconcilePayload.from(latest);
        try {
            ReconcileResult reconcileResult = keycloakUserSyncClient.reconcileUser(tenantRealm, payload);
            CasCompletionResult completion = outboxService.completeUserReconcileWithCas(
                    job.getId(),
                    job.getLeaseToken(),
                    latest.getId(),
                    payload.syncVersion(),
                    reconcileResult.keycloakSub(),
                    claimed.wasReclaimed(),
                    reconcileResult.fenced()
            );
            if (completion.casUpdated() && completion.reQueuedBecauseDirty()) {
                dispatchAsyncSafely(tenantRealm);
            }
        } catch (RuntimeException ex) {
            log.warn("Synchronous single-user Keycloak sync deferred for userId={} in tenant '{}': {}",
                    latest.getId(),
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            markUserReconcileRetrySafely(
                    job.getId(),
                    job.getLeaseToken(),
                    latest.getId(),
                    ex.getMessage(),
                    tenantRealm
            );
        }
    }

    private Optional<ClaimedOutboxJob> claimUserReconcileLeaseSafely(long userId, String tenantRealm) {
        try {
            return outboxService.claimUserReconcileLease(userId);
        } catch (RuntimeException ex) {
            log.warn("Unable to claim single-user outbox lease (userId={}, tenant='{}'): {}",
                    userId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            return Optional.empty();
        }
    }

    private void markUserReconcileRetrySafely(
            long outboxId, UUID leaseToken, long userId, String errorMessage, String tenantRealm) {
        try {
            outboxService.markUserReconcileRetryWithCas(outboxId, leaseToken, userId, errorMessage, false);
        } catch (RuntimeException ex) {
            log.warn("Failed to mark outbox retry after sync deferral (outboxId={}, tenant='{}'): {}",
                    outboxId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }

    private void dispatchAsyncSafely(String tenantRealm) {
        try {
            outboxService.dispatchPendingBatchAsync(tenantRealm, 1);
        } catch (RuntimeException ex) {
            log.warn("Async outbox catch-up dispatch deferred for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }
}
