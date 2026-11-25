package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Single-transaction PostgreSQL persistence boundary for attested user approval ({@code UC-AUTH-05})
 * and sync-first user rejection ({@code UC-AUTH-06}), strictly enforcing canonical lock ordering
 * ({@code tp_keycloak_outbox -> tp_user}) and zero Keycloak HTTP calls inside {@code @Transactional}.
 */
@Service
public class ApprovalPersistenceService {

    private final UserRepository userRepository;
    private final TrustedIdpRepository trustedIdpRepository;
    private final OutboxService outboxService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final SecurityAuditService securityAuditService;

    public ApprovalPersistenceService(
            UserRepository userRepository,
            TrustedIdpRepository trustedIdpRepository,
            OutboxService outboxService,
            RoleGovernancePolicy roleGovernancePolicy,
            SecurityAuditService securityAuditService) {
        this.userRepository = userRepository;
        this.trustedIdpRepository = trustedIdpRepository;
        this.outboxService = outboxService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.securityAuditService = securityAuditService;
    }

    @Transactional
    public ApproveTxResult approveUserTx(
            Long id,
            ApproveUserRequest request,
            List<String> normalizedRoles,
            String trimmedAttestation,
            CallerPrincipal caller) {
        UserEntity user = loadUserOrThrow(id);
        assertNotSystemUser(user);

        String callerSubject = caller != null ? caller.subject() : null;
        roleGovernancePolicy.assertNotSelfAction(callerSubject, user.getKeycloakSub(), "approve");

        if (!Objects.equals(request.version(), user.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        if (user.getStatus() != UserStatus.PENDING_APPROVAL && user.getStatus() != UserStatus.REJECTED) {
            throw new ApiException(
                    ApiErrorCode.INVALID_STATE_TRANSITION,
                    "User '" + id + "' cannot be approved from status " + user.getStatus() + "."
            );
        }

        if (user.getIdentitySource() == IdentitySource.EXTERNAL_IDP) {
            String idpAlias = user.getIdpAlias();
            if (idpAlias == null || idpAlias.isBlank() || !trustedIdpRepository.existsByIdpAliasAndEnabledTrue(idpAlias)) {
                throw new ApiException(
                        ApiErrorCode.IDP_TRUST_REVOKED,
                        "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(idpAlias)
                                + "' is missing or disabled."
                );
            }
        }

        boolean unverifiedIdentity = !user.isEmailVerifiedAtStaging()
                || (user.getIdentitySource() == IdentitySource.EXTERNAL_IDP && !user.isIdpVerifiedAtStaging());
        if (unverifiedIdentity && (!Boolean.TRUE.equals(request.confirmUnverifiedIdentity()) || trimmedAttestation == null)) {
            throw new ApiException(
                    ApiErrorCode.UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED,
                    "Explicit confirmUnverifiedIdentity=true and non-blank attestationNote are required to approve an unverified identity."
            );
        }

        if (userRepository.existsActiveOrDisabledByEmailAndIdNot(user.getEmailId(), user.getId())) {
            throw new ApiException(
                    ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                    "An active or disabled user already claims this email address."
            );
        }
        if (userRepository.existsActiveOrDisabledByUserNameAndIdNot(user.getUserName(), user.getId())) {
            throw new ApiException(
                    ApiErrorCode.DUPLICATE_RESOURCE,
                    "A user with username '" + ProblemDetailFactory.sanitizeForLog(user.getUserName()) + "' already exists."
            );
        }

        Long approverUserId = resolveActorUserId(callerSubject);
        long nextSyncVersion = nextSyncVersion(user);
        // Canonical lock order: tp_keycloak_outbox -> tp_user (enqueue BEFORE mutating Hibernate-managed UserEntity)
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

        user.setStatus(UserStatus.ACTIVE);
        user.setProvisioningMode(ProvisioningMode.JIT_ADMIN_APPROVED);
        user.setDesiredRoles(normalizedRoles);
        user.setDesiredGroups(null);
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setApprovedById(approverUserId);
        user.setApprovedOn(Instant.now());
        user.setApprovalAttestation(trimmedAttestation);
        user.setRejectionReason(null);
        user.setUpdatedBy(callerSubject);

        UserEntity saved;
        try {
            saved = userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException ex) {
            throw translateConflictWithoutSql(ex);
        }

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("identitySource", saved.getIdentitySource().name());
        auditMeta.put("attestedUnverifiedIdentity", unverifiedIdentity);
        auditMeta.put("syncVersion", saved.getSyncVersion());
        auditMeta.put("desiredRolesCount", normalizedRoles != null ? normalizedRoles.size() : 0);
        if (saved.getIdpAlias() != null) {
            auditMeta.put("idpAlias", saved.getIdpAlias());
        }
        securityAuditService.record(
                "USER_APPROVED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                callerSubject,
                approverUserId,
                auditMeta
        );
        return new ApproveTxResult(UserResponse.from(saved), saved.getSyncVersion());
    }

    @Transactional
    public RejectPhaseAResult rejectUserPhaseATx(
            Long id,
            RejectUserRequest request,
            String trimmedReason,
            CallerPrincipal caller) {
        UserEntity user = loadUserOrThrow(id);
        assertNotSystemUser(user);

        String callerSubject = caller != null ? caller.subject() : null;
        roleGovernancePolicy.assertNotSelfAction(callerSubject, user.getKeycloakSub(), "reject");

        if (!Objects.equals(request.version(), user.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        if (user.getStatus() != UserStatus.PENDING_APPROVAL) {
            throw new ApiException(
                    ApiErrorCode.INVALID_STATE_TRANSITION,
                    "User '" + id + "' cannot be rejected from status " + user.getStatus() + "."
            );
        }

        Long actorUserId = resolveActorUserId(callerSubject);
        long nextSyncVersion = nextSyncVersion(user);
        // Canonical lock order: tp_keycloak_outbox -> tp_user
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

        user.setStatus(UserStatus.REJECTED);
        user.setRejectionReason(trimmedReason);
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setUpdatedBy(callerSubject);

        UserEntity saved = userRepository.saveAndFlush(user);

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("identitySource", saved.getIdentitySource().name());
        auditMeta.put("syncVersion", saved.getSyncVersion());
        if (saved.getIdpAlias() != null) {
            auditMeta.put("idpAlias", saved.getIdpAlias());
        }
        securityAuditService.record(
                "USER_REJECTED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                callerSubject,
                actorUserId,
                auditMeta
        );
        return new RejectPhaseAResult(
                saved.getId(),
                saved.getKeycloakSub(),
                saved.getSyncVersion(),
                saved.getRejectionReason()
        );
    }

    @Transactional
    public CasCompletionResult markRevocationSyncedTx(
            Long outboxId,
            UUID leaseToken,
            Long userId,
            String keycloakSub,
            long syncVersion,
            boolean wasReclaimed) {
        return outboxService.completeUserRevocationSync(
                outboxId,
                leaseToken,
                userId,
                syncVersion,
                keycloakSub,
                wasReclaimed
        );
    }

    private UserEntity loadUserOrThrow(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + id + "' was not found."
                ));
    }

    private Long resolveActorUserId(String callerSubject) {
        if (callerSubject == null || callerSubject.isBlank()) {
            return null;
        }
        return userRepository.findByKeycloakSub(callerSubject)
                .map(UserEntity::getId)
                .orElse(null);
    }

    private static void assertNotSystemUser(UserEntity user) {
        if ("system".equalsIgnoreCase(user.getUserName())) {
            throw new ApiException(
                    ApiErrorCode.ACCESS_DENIED,
                    "The seeded system user cannot be approved or rejected."
            );
        }
    }

    private static long nextSyncVersion(UserEntity user) {
        Long current = user.getSyncVersion();
        return (current == null ? 0L : current) + 1L;
    }

    private static ApiException translateConflictWithoutSql(DataIntegrityViolationException ex) {
        Throwable cursor = ex;
        while (cursor != null) {
            if (cursor instanceof ConstraintViolationException hce && hce.getConstraintName() != null) {
                if (hce.getConstraintName().toLowerCase(Locale.ROOT).contains("uq_tp_user_active_email")) {
                    return new ApiException(
                            ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                            "An active or disabled user already claims this email address."
                    );
                }
            }
            if (cursor.getMessage() != null
                    && cursor.getMessage().toLowerCase(Locale.ROOT).contains("uq_tp_user_active_email")) {
                return new ApiException(
                        ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                        "An active or disabled user already claims this email address."
                );
            }
            cursor = cursor.getCause();
        }
        return new ApiException(
                ApiErrorCode.DUPLICATE_RESOURCE,
                "A user with the same unique identifier already exists."
        );
    }

    public record ApproveTxResult(UserResponse response, long syncVersion) {
    }

    public record RejectPhaseAResult(Long userId, String keycloakSub, long syncVersion, String rejectionReason) {
    }
}
