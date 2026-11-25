package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.approval.dto.ApprovalQueueItemResponse;
import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserResponse;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RevocationAttemptOutcome;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Orchestrates tenant onboarding approval queue retrieval ({@code UC-AUTH-04}), attested user
 * approval ({@code UC-AUTH-05}), and synchronous-first rejection ({@code UC-AUTH-06}), keeping all
 * Keycloak network I/O strictly outside PostgreSQL transactions.
 */
@Slf4j
@Service
public class ApprovalService {

    private static final int MAX_PAGE_SIZE = 100;
    private static final int MAX_ROLE_GROUP_LIST_SIZE = 100;
    private static final int MAX_ROLE_GROUP_NAME_LENGTH = 255;
    private static final int MAX_NOTE_OR_REASON_LENGTH = 500;
    private static final int APPROVE_DISPATCH_ITERATIONS = 3;

    private final UserRepository userRepository;
    private final ApprovalPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final OutboxService outboxService;
    private final KeycloakUserSyncClient keycloakUserSyncClient;

    public ApprovalService(
            UserRepository userRepository,
            ApprovalPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            OutboxService outboxService,
            KeycloakUserSyncClient keycloakUserSyncClient) {
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.outboxService = outboxService;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
    }

    @Transactional(readOnly = true)
    public PageResponse<ApprovalQueueItemResponse> getApprovalQueue(UserStatus status, int page, int size) {
        UserStatus effectiveStatus = status != null ? status : UserStatus.PENDING_APPROVAL;
        if (effectiveStatus != UserStatus.PENDING_APPROVAL && effectiveStatus != UserStatus.REJECTED) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Approval queue status filter must be PENDING_APPROVAL or REJECTED."
            );
        }
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }

        Pageable pageable = PageRequest.of(
                page,
                size,
                Sort.by(Sort.Order.desc("createdAt"), Sort.Order.desc("id"))
        );
        Page<UserEntity> resultPage = userRepository.findByStatus(effectiveStatus, pageable);
        return PageResponse.from(resultPage.map(ApprovalQueueItemResponse::from));
    }

    public UserResponse approveUser(Long id, ApproveUserRequest request, CallerPrincipal caller) {
        List<String> normalizedGroups = normalizeStringList(request.groups(), "groups");
        if (normalizedGroups != null && !normalizedGroups.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Group assignment during onboarding approval is disabled until Group Governance (Phase 4B) is enabled."
            );
        }

        List<String> normalizedRoles = normalizeStringList(request.roles(), "roles");
        String trimmedAttestation = validateOptionalText(request.attestationNote(), "attestationNote");

        // Perform Keycloak composite-role expansion strictly outside any PostgreSQL transaction
        roleGovernancePolicy.assertStrictlyTier3Roles(
                caller.tenantRealm(),
                normalizedRoles != null ? normalizedRoles : List.of()
        );

        ApprovalPersistenceService.ApproveTxResult approved = persistenceService.approveUserTx(
                id, request, normalizedRoles, trimmedAttestation, caller);

        dispatchOutboxSafely(caller.tenantRealm(), APPROVE_DISPATCH_ITERATIONS);

        return userRepository.findById(approved.response().id())
                .filter(latest -> latest.getStatus() == UserStatus.ACTIVE
                        && latest.getSyncVersion() != null
                        && latest.getSyncVersion() >= approved.syncVersion())
                .map(UserResponse::from)
                .orElse(approved.response());
    }

    public RejectOutcome rejectUser(Long id, RejectUserRequest request, CallerPrincipal caller) {
        String trimmedReason = validateRequiredText(request.reason(), "reason");

        // Phase A: Commit PostgreSQL REJECTED status + coalesced RECONCILE_USER + audit log
        ApprovalPersistenceService.RejectPhaseAResult phaseA =
                persistenceService.rejectUserPhaseATx(id, request, trimmedReason, caller);

        if (phaseA.keycloakSub() == null || phaseA.keycloakSub().isBlank()) {
            return deferredOutcome(phaseA);
        }

        // Phase B: Serialize synchronous Keycloak disable + logout through the aggregate outbox lease
        Optional<ClaimedOutboxJob> claimedOpt = claimUserReconcileLeaseSafely(phaseA.userId(), caller.tenantRealm());
        if (claimedOpt.isEmpty()) {
            return deferredOutcome(phaseA);
        }

        ClaimedOutboxJob claimed = claimedOpt.get();
        KeycloakOutboxEventEntity job = claimed.event();
        if (job.getTargetVersion() != null && job.getTargetVersion() > phaseA.syncVersion()) {
            releaseUserReconcileSafely(job.getId(), job.getLeaseToken(), caller.tenantRealm());
            dispatchOutboxSafely(caller.tenantRealm(), 1);
            return deferredOutcome(phaseA);
        }

        RevocationAttemptOutcome outcome = invokeRevocationSafely(
                caller.tenantRealm(),
                phaseA.keycloakSub(),
                phaseA.syncVersion()
        );
        if (outcome == RevocationAttemptOutcome.REVOKED) {
            CasCompletionResult completion = persistenceService.markRevocationSyncedTx(
                    job.getId(),
                    job.getLeaseToken(),
                    phaseA.userId(),
                    phaseA.keycloakSub(),
                    phaseA.syncVersion(),
                    claimed.wasReclaimed()
            );
            if (completion.casUpdated() && !completion.reQueuedBecauseDirty()) {
                return new RejectOutcome(
                        true,
                        new RejectUserResponse(
                                phaseA.userId(),
                                UserStatus.REJECTED,
                                SyncStatus.SYNCED,
                                phaseA.rejectionReason()
                        )
                );
            }
            if (completion.reQueuedBecauseDirty()) {
                dispatchOutboxSafely(caller.tenantRealm(), 1);
            }
            return deferredOutcome(phaseA);
        }

        boolean mayHaveLeftInFlightWrite = outcome == RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
        deferUserRevocationSafely(
                job.getId(),
                job.getLeaseToken(),
                phaseA.userId(),
                revocationDeferReason(outcome),
                mayHaveLeftInFlightWrite,
                caller.tenantRealm()
        );
        return deferredOutcome(phaseA);
    }

    private Optional<ClaimedOutboxJob> claimUserReconcileLeaseSafely(long userId, String tenantRealm) {
        try {
            return outboxService.claimUserReconcileLease(userId);
        } catch (RuntimeException ex) {
            log.warn("Unable to claim outbox lease for synchronous rejection (userId={}, tenant='{}'): {}",
                    userId,
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            return Optional.empty();
        }
    }

    private RevocationAttemptOutcome invokeRevocationSafely(
            String tenantRealm, String keycloakSub, long syncVersion) {
        try {
            return keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(
                    tenantRealm,
                    keycloakSub,
                    syncVersion,
                    UserStatus.REJECTED.name()
            );
        } catch (RuntimeException ex) {
            log.warn("Synchronous Keycloak rejection threw unexpectedly for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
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
            log.warn("Failed to defer outbox lease after sync rejection (outboxId={}, tenant='{}'): {}",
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

    private void dispatchOutboxSafely(String tenantRealm, int maxIterations) {
        if (tenantRealm == null || tenantRealm.isBlank() || "public".equals(tenantRealm)) {
            return;
        }
        try {
            outboxService.dispatchPendingBatch(tenantRealm, maxIterations);
        } catch (RuntimeException ex) {
            log.warn("Post-commit approval outbox dispatch deferred for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }

    private static RejectOutcome deferredOutcome(ApprovalPersistenceService.RejectPhaseAResult phaseA) {
        return new RejectOutcome(
                false,
                new RejectUserResponse(
                        phaseA.userId(),
                        UserStatus.REJECTED,
                        SyncStatus.PENDING_SYNC,
                        phaseA.rejectionReason()
                )
        );
    }

    static String revocationDeferReason(RevocationAttemptOutcome outcome) {
        return switch (outcome) {
            case FENCED -> "Fenced by higher awgment_sync_version in Keycloak.";
            case DEFERRED_BEFORE_WRITE -> "Keycloak user not found or synchronous revocation failed before write.";
            case DEFERRED_UNCERTAIN -> "Synchronous Keycloak revocation timed out or failed in-flight.";
            case REVOKED -> "Completed";
        };
    }

    private static List<String> normalizeStringList(List<String> rawItems, String fieldName) {
        if (rawItems == null) {
            return null;
        }
        if (rawItems.size() > MAX_ROLE_GROUP_LIST_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    fieldName + " must not exceed " + MAX_ROLE_GROUP_LIST_SIZE + " items."
            );
        }
        LinkedHashSet<String> deduplicated = new LinkedHashSet<>();
        for (String item : rawItems) {
            if (item == null || item.isBlank()) {
                throw new ApiException(
                        ApiErrorCode.VALIDATION_FAILED,
                        fieldName + " must not contain null or blank entries."
                );
            }
            String trimmed = item.trim();
            if (trimmed.length() > MAX_ROLE_GROUP_NAME_LENGTH) {
                throw new ApiException(
                        ApiErrorCode.VALIDATION_FAILED,
                        fieldName + " entries must not exceed " + MAX_ROLE_GROUP_NAME_LENGTH + " characters."
                );
            }
            deduplicated.add(trimmed);
        }
        return new ArrayList<>(deduplicated);
    }

    private static String validateOptionalText(String rawValue, String fieldName) {
        if (rawValue == null || rawValue.isBlank()) {
            return null;
        }
        String trimmed = rawValue.trim();
        if (trimmed.length() > MAX_NOTE_OR_REASON_LENGTH) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    fieldName + " must not exceed " + MAX_NOTE_OR_REASON_LENGTH + " characters."
            );
        }
        return trimmed;
    }

    private static String validateRequiredText(String rawValue, String fieldName) {
        String trimmed = validateOptionalText(rawValue, fieldName);
        if (trimmed == null) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, fieldName + " must not be blank.");
        }
        return trimmed;
    }

    public record RejectOutcome(boolean revokedSynchronously, RejectUserResponse response) {
    }
}
