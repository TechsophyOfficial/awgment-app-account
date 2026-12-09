package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard;
import com.techsophy.tsf.account.approval.dto.ApprovalQueueItemResponse;
import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserResponse;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.outbox.SingleUserReconcileCoordinator;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserPersistenceService;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Orchestrates tenant onboarding approval queue retrieval ({@code UC-AUTH-04}), attested user
 * approval ({@code UC-AUTH-05}), and synchronous-first rejection ({@code UC-AUTH-06}), keeping all
 * Keycloak network I/O strictly outside PostgreSQL transactions.
 */
@Service
public class ApprovalService {

    private static final int MAX_PAGE_SIZE = 100;
    private static final int MAX_NOTE_OR_REASON_LENGTH = 500;

    private final UserRepository userRepository;
    private final NewUserGroupGuard groupGuard;
    private final ApprovalPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final SingleUserReconcileCoordinator singleUserReconcileCoordinator;
    private final UserRevocationCoordinator userRevocationCoordinator;

    public ApprovalService(
            UserRepository userRepository,
            ApprovalPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            SingleUserReconcileCoordinator singleUserReconcileCoordinator,
            UserRevocationCoordinator userRevocationCoordinator,
            NewUserGroupGuard groupGuard) {
        this.groupGuard = groupGuard;
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.singleUserReconcileCoordinator = singleUserReconcileCoordinator;
        this.userRevocationCoordinator = userRevocationCoordinator;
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
        List<String> normalizedGroups = UserPersistenceService.normalizeStringList(request.groups(), "groups");
        List<String> normalizedRoles = UserPersistenceService.normalizeStringList(request.roles(), "roles");
        String trimmedAttestation = validateOptionalText(request.attestationNote(), "attestationNote");

        // Perform Keycloak composite-role expansion strictly outside any PostgreSQL transaction
        roleGovernancePolicy.assertStrictlyTier3Roles(
                caller.tenantRealm(),
                normalizedRoles != null ? normalizedRoles : List.of()
        );

        groupGuard.requireRolesExist(caller.tenantRealm(), normalizedRoles);
        List<String> groupIds = groupGuard.authorize(normalizedGroups, caller, true);

        ApprovalPersistenceService.ApproveTxResult approved = persistenceService.approveUserTx(
                id, request, normalizedRoles, groupIds, trimmedAttestation, caller);

        // Converge ONLY the newly approved user via its single-user outbox lease; any concurrent
        // dirty updates or lease contention trigger non-blocking async catch-up dispatch.
        singleUserReconcileCoordinator.reconcileSingleUserOrDeferAsync(
                approved.savedUser(),
                caller.tenantRealm(),
                true
        );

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

        // Phase B: Serialize synchronous Keycloak disable + logout through the shared revocation coordinator
        boolean revokedSynchronously = userRevocationCoordinator.revokeSynchronouslyOrDefer(
                phaseA.userId(),
                caller.tenantRealm(),
                phaseA.keycloakSub(),
                phaseA.syncVersion(),
                UserStatus.REJECTED
        );
        return new RejectOutcome(
                revokedSynchronously,
                new RejectUserResponse(
                        phaseA.userId(),
                        UserStatus.REJECTED,
                        revokedSynchronously ? SyncStatus.SYNCED : SyncStatus.PENDING_SYNC,
                        phaseA.rejectionReason()
                )
        );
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
