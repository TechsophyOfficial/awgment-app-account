package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.approval.dto.ApprovalQueueItemResponse;
import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RevocationAttemptOutcome;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.SingleUserReconcileCoordinator;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ApprovalService} and {@link ApprovalPersistenceService} covering
 * UC-AUTH-04..06, attestation preconditions, 4-tier composite escalation checks, canonical lock ordering,
 * DataIntegrityViolationException mapping, and sync-first rejection Phase B outbox fencing.
 */
class ApprovalServiceTest {

    private static final String REALM = "acme";
    private static final CallerPrincipal APPROVER = new CallerPrincipal(
            "approver-sub-1", REALM, Set.of("awgment-account-admin"), false);

    private UserRepository userRepository;
    private TrustedIdpRepository trustedIdpRepository;
    private OutboxService outboxService;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private SecurityAuditService securityAuditService;
    private ApprovalService approvalService;
    private com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard groupGuard;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        trustedIdpRepository = mock(TrustedIdpRepository.class);
        outboxService = mock(OutboxService.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        securityAuditService = mock(SecurityAuditService.class);

        RoleCompositeExpander expander = (tenantRealm, directRoles) -> {
            if (directRoles != null && directRoles.contains("bundle-with-tier2")) {
                return Set.of("bundle-with-tier2", "awgment-account-read");
            }
            if (directRoles != null && directRoles.contains("bundle-with-tier1")) {
                return Set.of("bundle-with-tier1", "awgment-account-admin");
            }
            return directRoles == null ? Set.of() : Set.copyOf(directRoles);
        };
        RoleGovernancePolicy roleGovernancePolicy = new RoleGovernancePolicy(expander);

        when(userRepository.findByKeycloakSub("approver-sub-1")).thenReturn(Optional.of(
                userEntity(1001L, "approver-sub-1", "acme-approver",
                        "approver" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, null,
                        UserStatus.ACTIVE, true, false, 0L)
        ));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> {
            UserEntity entity = inv.getArgument(0);
            if (entity.getOptLockVersion() == null) {
                entity.setOptLockVersion(0L);
            }
            entity.setUpdatedAt(Instant.now());
            return entity;
        });

        groupGuard = org.mockito.Mockito.mock(com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard.class);
        ApprovalPersistenceService persistenceService = new ApprovalPersistenceService(
                userRepository,
                trustedIdpRepository,
                outboxService,
                roleGovernancePolicy,
                securityAuditService,
                org.mockito.Mockito.mock(com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard.class)
        );
        approvalService = new ApprovalService(
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                new SingleUserReconcileCoordinator(outboxService, keycloakUserSyncClient, userRepository),
                new UserRevocationCoordinator(outboxService, keycloakUserSyncClient),
                groupGuard
        );
    }

    @Test
    void approveUserShouldRefuseUnknownRolesBeforeAnythingIsSaved() {
        doThrow(new ApiException(ApiErrorCode.VALIDATION_FAILED, "Unknown Keycloak roles: no-such-role"))
                .when(groupGuard).requireRolesExist(any(), any());

        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, List.of("no-such-role"), null, null, null), APPROVER))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void getApprovalQueueShouldDefaultToPendingApprovalSortDeterministicallyAndValidateInputs() {
        UserEntity pending = userEntity(
                2001L, "kc-pending-1", "pending.user", "pending" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, false, false, 0L);
        pending.setProvisioningMode(ProvisioningMode.JIT_PENDING);
        pending.setDepartment("Engineering");
        UserEntity rejected = userEntity(
                2002L, "kc-rej-1", "rejected.user", "rejected" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", UserStatus.REJECTED, true, false, 1L);
        rejected.setRejectionReason("Unrecognized contractor");

        when(userRepository.findByStatus(eq(UserStatus.PENDING_APPROVAL), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(pending)));
        when(userRepository.findByStatus(eq(UserStatus.REJECTED), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(rejected)));

        PageResponse<ApprovalQueueItemResponse> defaultQueue = approvalService.getApprovalQueue(null, 0, 20);
        assertThat(defaultQueue.content()).hasSize(1);
        ApprovalQueueItemResponse item = defaultQueue.content().getFirst();
        assertThat(item.id()).isEqualTo(2001L);
        assertThat(item.emailVerifiedAtStaging()).isFalse();
        assertThat(item.idpVerifiedAtStaging()).isFalse();
        assertThat(item.provisioningMode()).isEqualTo(ProvisioningMode.JIT_PENDING);

        PageResponse<ApprovalQueueItemResponse> rejectedQueue =
                approvalService.getApprovalQueue(UserStatus.REJECTED, 0, 10);
        assertThat(rejectedQueue.content()).hasSize(1);
        assertThat(rejectedQueue.content().getFirst().rejectionReason()).isEqualTo("Unrecognized contractor");

        verify(userRepository).findByStatus(eq(UserStatus.PENDING_APPROVAL), argThat(p ->
                p.getPageNumber() == 0
                        && p.getPageSize() == 20
                        && Sort.Order.desc("createdAt").equals(p.getSort().getOrderFor("createdAt"))
                        && Sort.Order.desc("id").equals(p.getSort().getOrderFor("id"))));

        assertThatThrownBy(() -> approvalService.getApprovalQueue(UserStatus.ACTIVE, 0, 20))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.getApprovalQueue(UserStatus.DISABLED, 0, 20))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.getApprovalQueue(UserStatus.PENDING_APPROVAL, -1, 20))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.getApprovalQueue(UserStatus.PENDING_APPROVAL, 0, 0))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.getApprovalQueue(UserStatus.PENDING_APPROVAL, 0, 101))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
    }

    @Test
    void approveUserShouldFollowCanonicalLockOrderAssignTier3RolesAndDispatchOutbox() {
        UserEntity pending = userEntity(
                2001L, "kc-pending-1", "alice.pending", "alice.p" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        pending.setSyncVersion(1L);
        when(userRepository.findById(2001L)).thenReturn(Optional.of(pending));

        ApproveUserRequest request = new ApproveUserRequest(
                0L, List.of("awgment-user", "viewer", "awgment-user"), List.of(), null, "  Verified via HR  ");
        UserResponse approved = approvalService.approveUser(2001L, request, APPROVER);

        assertThat(approved.status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(approved.provisioningMode()).isEqualTo(ProvisioningMode.JIT_ADMIN_APPROVED);
        assertThat(approved.desiredRoles()).containsExactly("awgment-user", "viewer");
        assertThat(approved.desiredGroups()).isNull();
        assertThat(pending.getSyncVersion()).isEqualTo(2L);
        assertThat(pending.getApprovedById()).isEqualTo(1001L);
        assertThat(pending.getApprovedOn()).isNotNull();
        assertThat(pending.getApprovalAttestation()).isEqualTo("Verified via HR");
        assertThat(pending.getRejectionReason()).isNull();

        InOrder order = inOrder(outboxService, userRepository);
        order.verify(outboxService).enqueueUserReconcile(2001L, 2L);
        order.verify(userRepository).saveAndFlush(pending);

        verify(outboxService).claimUserReconcileLease(2001L);
        verify(outboxService).dispatchPendingBatchAsync(REALM, 1);
        verify(outboxService, never()).dispatchPendingBatch(anyString(), anyInt());
        verify(securityAuditService).record(
                eq("USER_APPROVED"),
                eq("USER"),
                eq("2001"),
                eq(AuditOutcome.SUCCESS),
                eq("approver-sub-1"),
                eq(1001L),
                argThat(meta -> Boolean.FALSE.equals(meta.get("attestedUnverifiedIdentity"))
                        && Long.valueOf(2L).equals(meta.get("syncVersion")))
        );
    }

    @Test
    void approveUserShouldReApproveRejectedExternalIdpUserAndEnforceAttestationPreconditions() {
        UserEntity unverifiedLocal = userEntity(
                2003L, "kc-unv-1", "unverified.local", "unverified" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, false, false, 0L);
        when(userRepository.findById(2003L)).thenReturn(Optional.of(unverifiedLocal));

        assertThatThrownBy(() -> approvalService.approveUser(
                2003L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED);

        assertThatThrownBy(() -> approvalService.approveUser(
                2003L, new ApproveUserRequest(0L, List.of("awgment-user"), null, true, "   "), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED);

        UserEntity unverifiedExt = userEntity(
                2004L, "kc-ext-unv", "ext.unv", "ext.unv" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", UserStatus.REJECTED, true, false, 2L);
        unverifiedExt.setRejectionReason("Missing IdP tenant match on first attempt");
        when(trustedIdpRepository.existsByIdpAliasAndEnabledTrue("entra-acme")).thenReturn(true);
        when(userRepository.findById(2004L)).thenReturn(Optional.of(unverifiedExt));

        assertThatThrownBy(() -> approvalService.approveUser(
                2004L, new ApproveUserRequest(2L, null, null, false, "note"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED);

        UserResponse approvedExt = approvalService.approveUser(
                2004L,
                new ApproveUserRequest(2L, null, null, true, "Confirmed corporate ticket #441"),
                APPROVER
        );
        assertThat(approvedExt.status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(approvedExt.desiredRoles()).isNull();
        assertThat(unverifiedExt.getRejectionReason()).isNull();
        assertThat(unverifiedExt.getApprovalAttestation()).isEqualTo("Confirmed corporate ticket #441");
        verify(securityAuditService).record(
                eq("USER_APPROVED"),
                eq("USER"),
                eq("2004"),
                eq(AuditOutcome.SUCCESS),
                eq("approver-sub-1"),
                eq(1001L),
                argThat(meta -> Boolean.TRUE.equals(meta.get("attestedUnverifiedIdentity"))
                        && "entra-acme".equals(meta.get("idpAlias")))
        );
    }

    @Test
    void approveUserShouldEnforceValidationEscalationTrustConcurrencyAndDuplicateGuards() {
        // Blank/oversized roles or >100 items or oversized attestation
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, Collections.singletonList(" "), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, List.of("r".repeat(256)), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        List<String> tooManyRoles = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            tooManyRoles.add("role-" + i);
        }
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, tooManyRoles, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, null, null, true, "x".repeat(501)), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // Composite Tier 1 & Tier 2 escalation blocked before DB lookup
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, List.of("bundle-with-tier1"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);
        assertThatThrownBy(() -> approvalService.approveUser(
                2001L, new ApproveUserRequest(0L, List.of("bundle-with-tier2"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);
        verifyNoInteractions(userRepository);

        // Missing user -> 404
        when(userRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> approvalService.approveUser(
                9999L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // System user -> 403
        UserEntity sys = userEntity(
                1L, null, "system", "system" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false, 0L);
        when(userRepository.findById(1L)).thenReturn(Optional.of(sys));
        assertThatThrownBy(() -> approvalService.approveUser(
                1L, new ApproveUserRequest(0L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ACCESS_DENIED);

        // Self-approval -> 403 SELF_ACTION_FORBIDDEN
        UserEntity selfPending = userEntity(
                2005L, "approver-sub-1", "self.admin", "self" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2005L)).thenReturn(Optional.of(selfPending));
        assertThatThrownBy(() -> approvalService.approveUser(
                2005L, new ApproveUserRequest(0L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.SELF_ACTION_FORBIDDEN);

        // Null list element inside roles -> 400 VALIDATION_FAILED
        assertThatThrownBy(() -> approvalService.approveUser(
                2006L, new ApproveUserRequest(0L, Collections.singletonList(null), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // Version mismatch -> 409 CONCURRENT_MODIFICATION
        UserEntity pending = userEntity(
                2006L, "kc-6", "bob", "bob" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 3L);
        when(userRepository.findById(2006L)).thenReturn(Optional.of(pending));
        assertThatThrownBy(() -> approvalService.approveUser(
                2006L, new ApproveUserRequest(2L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        // Invalid status -> 409 INVALID_STATE_TRANSITION
        UserEntity active = userEntity(
                2007L, "kc-7", "carol", "carol" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false, 0L);
        when(userRepository.findById(2007L)).thenReturn(Optional.of(active));
        assertThatThrownBy(() -> approvalService.approveUser(
                2007L, new ApproveUserRequest(0L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // Revoked / blank external IdP -> 403 IDP_TRUST_REVOKED
        UserEntity extDisabled = userEntity(
                2008L, "kc-8", "dave", "dave" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "revoked-idp", UserStatus.PENDING_APPROVAL, true, true, 0L);
        when(userRepository.findById(2008L)).thenReturn(Optional.of(extDisabled));
        when(trustedIdpRepository.existsByIdpAliasAndEnabledTrue("revoked-idp")).thenReturn(false);
        assertThatThrownBy(() -> approvalService.approveUser(
                2008L, new ApproveUserRequest(0L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED);

        UserEntity extNullAlias = userEntity(
                2009L, "kc-9", "erin", "erin" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, " ", UserStatus.PENDING_APPROVAL, true, true, 0L);
        when(userRepository.findById(2009L)).thenReturn(Optional.of(extNullAlias));
        assertThatThrownBy(() -> approvalService.approveUser(
                2009L, new ApproveUserRequest(0L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED);

        // Verified EXTERNAL_IDP approval succeeds without attestationNote & null syncVersion initializes to 1
        UserEntity extVerified = userEntity(
                2011L, "kc-11", "frank", "frank" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", UserStatus.PENDING_APPROVAL, true, true, 0L);
        extVerified.setSyncVersion(null);
        when(trustedIdpRepository.existsByIdpAliasAndEnabledTrue("entra-acme")).thenReturn(true);
        when(userRepository.findById(2011L)).thenReturn(Optional.of(extVerified));
        UserResponse extApproved = approvalService.approveUser(
                2011L, new ApproveUserRequest(0L, null, null, null, null),
                new CallerPrincipal(" ", "public", Set.of("awgment-account-admin"), false));
        assertThat(extApproved.status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(extVerified.getSyncVersion()).isEqualTo(1L);

        // Email / username collision checks -> 409
        when(userRepository.existsActiveOrDisabledByEmailAndIdNot(pending.getEmailId(), 2006L)).thenReturn(true);
        assertThatThrownBy(() -> approvalService.approveUser(
                2006L, new ApproveUserRequest(3L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED);

        when(userRepository.existsActiveOrDisabledByEmailAndIdNot(pending.getEmailId(), 2006L)).thenReturn(false);
        when(userRepository.existsActiveOrDisabledByUserNameAndIdNot(pending.getUserName(), 2006L)).thenReturn(true);
        assertThatThrownBy(() -> approvalService.approveUser(
                2006L, new ApproveUserRequest(3L, null, null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);
    }

    @Test
    void approveUserShouldTranslateRaceDataIntegrityExceptionsAndTolerateDispatchFailure() {
        UserEntity pending = userEntity(
                2010L, "kc-10", "race.user", "race" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2010L)).thenReturn(Optional.of(pending));
        when(userRepository.saveAndFlush(pending)).thenThrow(new DataIntegrityViolationException(
                "duplicate",
                new ConstraintViolationException("dup", new SQLException("uq"), "uq_tp_user_active_email")
        ));

        assertThatThrownBy(() -> approvalService.approveUser(
                2010L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED);

        // Reset saveAndFlush, test generic username constraint + other Hibernate constraint + dispatch/reload fallbacks
        pending.setStatus(UserStatus.PENDING_APPROVAL);
        doThrow(new DataIntegrityViolationException("uq_tp_user_active_user_name",
                new ConstraintViolationException("dup", new SQLException("uq"), "uq_tp_user_active_user_name")))
                .when(userRepository).saveAndFlush(pending);
        assertThatThrownBy(() -> approvalService.approveUser(
                2010L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        pending.setStatus(UserStatus.PENDING_APPROVAL);
        doThrow(new DataIntegrityViolationException(null, new RuntimeException((String) null)))
                .when(userRepository).saveAndFlush(pending);
        assertThatThrownBy(() -> approvalService.approveUser(
                2010L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        pending.setStatus(UserStatus.PENDING_APPROVAL);
        doReturn(pending).when(userRepository).saveAndFlush(pending);
        doThrow(new RuntimeException("Keycloak offline")).when(outboxService).dispatchPendingBatchAsync(REALM, 1);
        UserResponse response = approvalService.approveUser(
                2010L, new ApproveUserRequest(0L, List.of(), null, null, null), APPROVER);
        assertThat(response.status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(response.syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        // Single-user lease convergence on approveUser syncs ONLY that user without blocking on batch drain
        UserEntity singleSync = userEntity(
                2011L, "kc-11", "single.sync", "single.sync" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        UUID singleLease = UUID.randomUUID();
        KeycloakOutboxEventEntity singleJob = new KeycloakOutboxEventEntity();
        singleJob.setId(5011L);
        singleJob.setLeaseToken(singleLease);
        when(userRepository.findById(2011L)).thenReturn(Optional.of(singleSync));
        doReturn(singleSync).when(userRepository).saveAndFlush(singleSync);
        when(outboxService.claimUserReconcileLease(2011L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(singleJob, false)));
        when(keycloakUserSyncClient.reconcileUser(eq(REALM), any()))
                .thenReturn(new com.techsophy.tsf.account.keycloak.ReconcileResult("kc-11", false));
        when(outboxService.completeUserReconcileWithCas(5011L, singleLease, 2011L, 2L, "kc-11", false, false))
                .thenAnswer(inv -> {
                    singleSync.setSyncStatus(SyncStatus.SYNCED);
                    singleSync.setSyncedVersion(2L);
                    return new CasCompletionResult(true, false);
                });
        UserResponse singleResp = approvalService.approveUser(
                2011L, new ApproveUserRequest(0L, List.of("awgment-user"), null, null, null), APPROVER);
        assertThat(singleResp.status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(singleResp.syncStatus()).isEqualTo(SyncStatus.SYNCED);
        verify(outboxService, never()).dispatchPendingBatch(anyString(), anyInt());

        // Reload filter mismatch (e.g., stale mock entity with lower syncVersion) falls back safely to approved.response()
        UserEntity staleReload = userEntity(
                2012L, "kc-12", "reload.fallback", "reload" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        UserEntity freshSaved = userEntity(
                2012L, "kc-12", "reload.fallback", "reload" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2012L))
                .thenReturn(Optional.of(freshSaved))
                .thenReturn(Optional.of(staleReload));
        doReturn(freshSaved).when(userRepository).saveAndFlush(freshSaved);
        UserResponse reloadFallback = approvalService.approveUser(
                2012L, new ApproveUserRequest(0L, List.of(), null, null, null),
                new CallerPrincipal(null, null, Set.of("awgment-account-admin"), false));
        assertThat(reloadFallback.status()).isEqualTo(UserStatus.ACTIVE);
    }

    @Test
    void rejectUserShouldCompleteSyncFirst200AndDefer202AcrossLeaseFencingAndFailureCases() {
        UserEntity pending = userEntity(
                2020L, "kc-rej-20", "rej.user", "rej" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        pending.setSyncVersion(1L);
        when(userRepository.findById(2020L)).thenReturn(Optional.of(pending));

        UUID leaseToken = UUID.randomUUID();
        KeycloakOutboxEventEntity job = new KeycloakOutboxEventEntity();
        job.setId(5001L);
        job.setLeaseToken(leaseToken);
        job.setTargetVersion(2L);
        when(outboxService.claimUserReconcileLease(2020L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(job, false)));
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(REALM, "kc-rej-20", 2L, "REJECTED"))
                .thenReturn(RevocationAttemptOutcome.REVOKED);
        when(outboxService.completeUserRevocationSync(5001L, leaseToken, 2020L, 2L, "kc-rej-20", false))
                .thenReturn(new CasCompletionResult(true, false));

        ApprovalService.RejectOutcome outcome = approvalService.rejectUser(
                2020L, new RejectUserRequest(0L, "  Not authorized  "), APPROVER);

        assertThat(outcome.revokedSynchronously()).isTrue();
        assertThat(outcome.response().status()).isEqualTo(UserStatus.REJECTED);
        assertThat(outcome.response().syncStatus()).isEqualTo(SyncStatus.SYNCED);
        assertThat(outcome.response().rejectionReason()).isEqualTo("Not authorized");

        InOrder order = inOrder(outboxService, userRepository);
        order.verify(outboxService).enqueueUserReconcile(2020L, 2L);
        order.verify(userRepository).saveAndFlush(pending);

        // Blank keycloakSub -> 202 deferred without KC call
        UserEntity noSub = userEntity(
                2021L, " ", "nosub", "nosub" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, false, false, 0L);
        when(userRepository.findById(2021L)).thenReturn(Optional.of(noSub));
        ApprovalService.RejectOutcome noSubOutcome = approvalService.rejectUser(
                2021L, new RejectUserRequest(0L, "Missing external proof"), APPROVER);
        assertThat(noSubOutcome.revokedSynchronously()).isFalse();
        assertThat(noSubOutcome.response().syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        // Superseded lease (targetVersion > phaseA.syncVersion) -> release + dispatch -> 202
        UserEntity superseded = userEntity(
                2022L, "kc-sup", "sup", "sup" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2022L)).thenReturn(Optional.of(superseded));
        KeycloakOutboxEventEntity newerJob = new KeycloakOutboxEventEntity();
        newerJob.setId(5002L);
        newerJob.setLeaseToken(leaseToken);
        newerJob.setTargetVersion(99L);
        when(outboxService.claimUserReconcileLease(2022L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(newerJob, false)));
        ApprovalService.RejectOutcome supOutcome = approvalService.rejectUser(
                2022L, new RejectUserRequest(0L, "Superseded"), APPROVER);
        assertThat(supOutcome.revokedSynchronously()).isFalse();
        verify(outboxService).releaseUserReconcileToPending(5002L, leaseToken);
        verify(outboxService).dispatchPendingBatchAsync(REALM, 1);

        // Dirty requeue on CAS completion -> dispatches and returns 202
        UserEntity dirty = userEntity(
                2023L, "kc-dirty", "dirty", "dirty" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2023L)).thenReturn(Optional.of(dirty));
        KeycloakOutboxEventEntity dirtyJob = new KeycloakOutboxEventEntity();
        dirtyJob.setId(5003L);
        dirtyJob.setLeaseToken(leaseToken);
        dirtyJob.setTargetVersion(2L);
        when(outboxService.claimUserReconcileLease(2023L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(dirtyJob, false)));
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(REALM, "kc-dirty", 2L, "REJECTED"))
                .thenReturn(RevocationAttemptOutcome.REVOKED);
        when(outboxService.completeUserRevocationSync(5003L, leaseToken, 2023L, 2L, "kc-dirty", false))
                .thenReturn(new CasCompletionResult(true, true));
        assertThat(approvalService.rejectUser(2023L, new RejectUserRequest(0L, "Dirty"), APPROVER)
                .revokedSynchronously()).isFalse();

        // Uncertain timeout / runtime exception -> defer with mayHaveLeftInFlightWrite=true -> 202
        UserEntity failRevoke = userEntity(
                2024L, "kc-fail", "fail", "fail" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2024L)).thenReturn(Optional.of(failRevoke));
        KeycloakOutboxEventEntity failJob = new KeycloakOutboxEventEntity();
        failJob.setId(5004L);
        failJob.setLeaseToken(leaseToken);
        failJob.setTargetVersion(2L);
        when(outboxService.claimUserReconcileLease(2024L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(failJob, false)));
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(REALM, "kc-fail", 2L, "REJECTED"))
                .thenThrow(new RuntimeException("Timed out"));
        assertThat(approvalService.rejectUser(2024L, new RejectUserRequest(0L, "KC timeout"), APPROVER)
                .revokedSynchronously()).isFalse();
        verify(outboxService).deferUserRevocationSync(
                eq(5004L), eq(leaseToken), eq(2024L), anyString(), eq(true));

        // Claim empty, claim throwing, FENCED, DEFERRED_BEFORE_WRITE, CAS false, and helper exception resilience
        UserEntity extReject = userEntity(
                2027L, "kc-ext-rej", "ext.rej", "ext.rej" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", UserStatus.PENDING_APPROVAL, true, true, 0L);
        when(userRepository.findById(2027L)).thenReturn(Optional.of(extReject));
        when(outboxService.claimUserReconcileLease(2027L)).thenThrow(new RuntimeException("DB lock"));
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "Claim threw"),
                new CallerPrincipal(null, "acme", Set.of("awgment-account-admin"), false)).revokedSynchronously())
                .isFalse();

        extReject.setStatus(UserStatus.PENDING_APPROVAL);
        doReturn(Optional.empty()).when(outboxService).claimUserReconcileLease(2027L);
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "Empty claim"), APPROVER)
                .revokedSynchronously()).isFalse();

        extReject.setStatus(UserStatus.PENDING_APPROVAL);
        doReturn(Optional.of(new ClaimedOutboxJob(failJob, false))).when(outboxService).claimUserReconcileLease(2027L);
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(eq(REALM), eq("kc-ext-rej"), anyLong(), eq("REJECTED")))
                .thenReturn(RevocationAttemptOutcome.FENCED);
        doThrow(new RuntimeException("Defer failed")).when(outboxService)
                .deferUserRevocationSync(eq(5004L), eq(leaseToken), eq(2027L), anyString(), eq(false));
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "Fenced"), APPROVER)
                .revokedSynchronously()).isFalse();

        extReject.setStatus(UserStatus.PENDING_APPROVAL);
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(eq(REALM), eq("kc-ext-rej"), anyLong(), eq("REJECTED")))
                .thenReturn(RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE);
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "Before write"), APPROVER)
                .revokedSynchronously()).isFalse();

        extReject.setStatus(UserStatus.PENDING_APPROVAL);
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(eq(REALM), eq("kc-ext-rej"), anyLong(), eq("REJECTED")))
                .thenReturn(RevocationAttemptOutcome.REVOKED);
        when(outboxService.completeUserRevocationSync(eq(5004L), eq(leaseToken), eq(2027L), anyLong(), eq("kc-ext-rej"), eq(false)))
                .thenReturn(new CasCompletionResult(false, false));
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "CAS lost"), APPROVER)
                .revokedSynchronously()).isFalse();

        extReject.setStatus(UserStatus.PENDING_APPROVAL);
        when(outboxService.claimUserReconcileLease(2027L)).thenReturn(Optional.of(new ClaimedOutboxJob(newerJob, false)));
        doThrow(new RuntimeException("Release failed")).when(outboxService).releaseUserReconcileToPending(5002L, leaseToken);
        assertThat(approvalService.rejectUser(2027L, new RejectUserRequest(0L, "Release threw"), APPROVER)
                .revokedSynchronously()).isFalse();

        assertThat(UserRevocationCoordinator.revocationDeferReason(RevocationAttemptOutcome.REVOKED))
                .isEqualTo("Completed");
    }

    @Test
    void rejectUserShouldEnforceValidationSelfActionStateAndConcurrencyGuards() {
        assertThatThrownBy(() -> approvalService.rejectUser(
                2020L, new RejectUserRequest(0L, "   "), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> approvalService.rejectUser(
                2020L, new RejectUserRequest(0L, "x".repeat(501)), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        when(userRepository.findById(2099L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> approvalService.rejectUser(
                2099L, new RejectUserRequest(0L, "Nope"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        UserEntity self = userEntity(
                2025L, "approver-sub-1", "self", "self2" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(2025L)).thenReturn(Optional.of(self));
        assertThatThrownBy(() -> approvalService.rejectUser(
                2025L, new RejectUserRequest(0L, "Self reject"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.SELF_ACTION_FORBIDDEN);

        UserEntity active = userEntity(
                2026L, "kc-act", "act", "act" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false, 1L);
        when(userRepository.findById(2026L)).thenReturn(Optional.of(active));
        assertThatThrownBy(() -> approvalService.rejectUser(
                2026L, new RejectUserRequest(1L, "Already active"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);
        assertThatThrownBy(() -> approvalService.rejectUser(
                2026L, new RejectUserRequest(0L, "Stale version"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        UserEntity sys = userEntity(
                1L, null, "system", "system" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false, 0L);
        when(userRepository.findById(1L)).thenReturn(Optional.of(sys));
        assertThatThrownBy(() -> approvalService.rejectUser(
                1L, new RejectUserRequest(0L, "System"), APPROVER))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ACCESS_DENIED);
    }

    private static UserEntity userEntity(
            Long id,
            String keycloakSub,
            String userName,
            String emailId,
            IdentitySource source,
            String idpAlias,
            UserStatus status,
            boolean emailVerified,
            boolean idpVerified,
            Long version) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName(userName);
        entity.setEmailId(emailId);
        entity.setFirstName("First");
        entity.setLastName("Last");
        entity.setIdentitySource(source);
        entity.setIdpAlias(idpAlias);
        entity.setEmailVerifiedAtStaging(emailVerified);
        entity.setIdpVerifiedAtStaging(idpVerified);
        entity.setProvisioningMode(ProvisioningMode.JIT_PENDING);
        entity.setStatus(status);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(0L);
        entity.setSyncStatus(SyncStatus.PENDING_SYNC);
        entity.setOptLockVersion(version);
        entity.setCreatedAt(Instant.now());
        entity.setUpdatedAt(Instant.now());
        return entity;
    }
}
