package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RevocationAttemptOutcome;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.UserStatus;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

/**
 * Shared Phase B synchronous-first Keycloak user revocation and outbox-lease fencing coordinator
 * used by both user deactivation ({@code UC-USER-04}) and onboarding rejection ({@code UC-AUTH-06}).
 */
@Slf4j
@Component
public class UserRevocationCoordinator {

    private final OutboxService outboxService;
    private final KeycloakUserSyncClient keycloakUserSyncClient;

    public UserRevocationCoordinator(
            OutboxService outboxService,
            KeycloakUserSyncClient keycloakUserSyncClient) {
        this.outboxService = outboxService;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
    }

    public boolean revokeSynchronouslyOrDefer(
            long userId,
            String tenantRealm,
            String keycloakSub,
            long syncVersion,
            UserStatus targetStatus) {
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return false;
        }

        Optional<ClaimedOutboxJob> claimedOpt = claimUserReconcileLeaseSafely(userId, tenantRealm);
        if (claimedOpt.isEmpty()) {
            return false;
        }

        ClaimedOutboxJob claimed = claimedOpt.get();
        KeycloakOutboxEventEntity job = claimed.event();
        if (job.getTargetVersion() != null && job.getTargetVersion() > syncVersion) {
            releaseUserReconcileSafely(job.getId(), job.getLeaseToken(), tenantRealm);
            dispatchAsyncSafely(tenantRealm);
            return false;
        }

        RevocationAttemptOutcome outcome = invokeRevocationSafely(
                tenantRealm,
                keycloakSub,
                syncVersion,
                targetStatus.name()
        );
        if (outcome == RevocationAttemptOutcome.REVOKED) {
            CasCompletionResult completion = outboxService.completeUserRevocationSync(
                    job.getId(),
                    job.getLeaseToken(),
                    userId,
                    syncVersion,
                    keycloakSub,
                    claimed.wasReclaimed()
            );
            if (completion.casUpdated() && !completion.reQueuedBecauseDirty()) {
                return true;
            }
            if (completion.reQueuedBecauseDirty()) {
                dispatchAsyncSafely(tenantRealm);
            }
            return false;
        }

        boolean mayHaveLeftInFlightWrite = outcome == RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
        deferUserRevocationSafely(
                job.getId(),
                job.getLeaseToken(),
                userId,
                revocationDeferReason(outcome),
                mayHaveLeftInFlightWrite,
                tenantRealm
        );
        return false;
    }

    public static String revocationDeferReason(RevocationAttemptOutcome outcome) {
        return switch (outcome) {
            case FENCED -> "Fenced by higher awgment_sync_version in Keycloak.";
            case DEFERRED_BEFORE_WRITE -> "Keycloak user not found or synchronous revocation failed before write.";
            case DEFERRED_UNCERTAIN -> "Synchronous Keycloak revocation timed out or failed in-flight.";
            case REVOKED -> "Completed";
        };
    }

    private Optional<ClaimedOutboxJob> claimUserReconcileLeaseSafely(long userId, String tenantRealm) {
        try {
            return outboxService.claimUserReconcileLease(userId);
        } catch (RuntimeException ex) {
            log.warn("Unable to claim outbox lease for synchronous revocation (userId={}, tenant='{}'): {}",
                    userId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            return Optional.empty();
        }
    }

    private RevocationAttemptOutcome invokeRevocationSafely(
            String tenantRealm, String keycloakSub, long syncVersion, String targetStatus) {
        try {
            return keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(
                    tenantRealm,
                    keycloakSub,
                    syncVersion,
                    targetStatus
            );
        } catch (RuntimeException ex) {
            log.warn("Synchronous Keycloak revocation threw unexpectedly for tenant '{}' targetStatus={}: {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    targetStatus,
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            return RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
        }
    }

    private void deferUserRevocationSafely(
            long outboxId,
            UUID leaseToken,
            long userId,
            String reason,
            boolean mayHaveLeftInFlightWrite,
            String tenantRealm) {
        try {
            outboxService.deferUserRevocationSync(
                    outboxId,
                    leaseToken,
                    userId,
                    reason,
                    mayHaveLeftInFlightWrite
            );
        } catch (RuntimeException ex) {
            log.warn("Failed to defer outbox lease after sync revocation (outboxId={}, tenant='{}'): {}",
                    outboxId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }

    private void releaseUserReconcileSafely(long outboxId, UUID leaseToken, String tenantRealm) {
        try {
            outboxService.releaseUserReconcileToPending(outboxId, leaseToken);
        } catch (RuntimeException ex) {
            log.warn("Failed to release superseded outbox lease (outboxId={}, tenant='{}'): {}",
                    outboxId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }

    private void dispatchAsyncSafely(String tenantRealm) {
        if (tenantRealm == null || tenantRealm.isBlank() || "public".equals(tenantRealm)) {
            return;
        }
        try {
            outboxService.dispatchPendingBatchAsync(tenantRealm, 1);
        } catch (RuntimeException ex) {
            log.warn("Post-revocation async outbox dispatch deferred for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }
}
