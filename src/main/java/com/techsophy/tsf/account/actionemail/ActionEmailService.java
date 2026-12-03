package com.techsophy.tsf.account.actionemail;

import com.techsophy.tsf.account.actionemail.dto.ActionEmailResponse;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.governance.TargetUserGovernanceResolver;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserEntityGuards;
import com.techsophy.tsf.account.user.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Set;

/**
 * Orchestrates rate-limited, at-most-once Keycloak action email flows ({@code UC-KC-05..07}),
 * running governance/Keycloak lookups outside PostgreSQL transactions and triggering
 * asynchronous post-commit outbox dispatch without blocking servlet threads.
 */
@Service
public class ActionEmailService {

    private static final List<String> PASSWORD_CHANGE_ACTIONS = List.of("UPDATE_PASSWORD");
    private static final List<String> RESEND_INVITE_ACTIONS = List.of("UPDATE_PASSWORD", "VERIFY_EMAIL");

    private final UserRepository userRepository;
    private final ActionEmailPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final OutboxService outboxService;
    private final TargetUserGovernanceResolver targetUserGovernanceResolver;

    public ActionEmailService(
            UserRepository userRepository,
            ActionEmailPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakUserSyncClient keycloakUserSyncClient,
            OutboxService outboxService) {
        this(
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                outboxService,
                new TargetUserGovernanceResolver(keycloakUserSyncClient)
        );
    }

    @Autowired
    public ActionEmailService(
            UserRepository userRepository,
            ActionEmailPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            OutboxService outboxService,
            TargetUserGovernanceResolver targetUserGovernanceResolver) {
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.outboxService = outboxService;
        this.targetUserGovernanceResolver = targetUserGovernanceResolver;
    }

    public ActionEmailResponse requestSelfPasswordChange(CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        if (caller.verifiedServiceAccount()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Service accounts cannot request human password change emails."
            );
        }
        String subject = caller.subject().trim();
        UserEntity callerUser = userRepository.findByKeycloakSub(subject)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Authenticated user profile was not found."
                ));
        ActionEmailResponse response = persistenceService.queueActionEmailTx(
                callerUser.getId(),
                PASSWORD_CHANGE_ACTIONS,
                subject,
                "CHANGE_PASSWORD"
        );
        OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        return response;
    }

    public ActionEmailResponse requestPasswordReset(Long targetUserId, CallerPrincipal caller) {
        return triggerAdminActionEmail(targetUserId, PASSWORD_CHANGE_ACTIONS, "PASSWORD_RESET", caller);
    }

    public ActionEmailResponse resendInvite(Long targetUserId, CallerPrincipal caller) {
        return triggerAdminActionEmail(targetUserId, RESEND_INVITE_ACTIONS, "RESEND_INVITE", caller);
    }

    private ActionEmailResponse triggerAdminActionEmail(
            Long targetUserId,
            List<String> actions,
            String triggerType,
            CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        UserEntity snapshot = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + targetUserId + "' was not found."
                ));
        UserEntityGuards.assertNotSystemUser(
                snapshot, "The seeded system user cannot receive password or invite emails.");
        ActionEmailPersistenceService.assertEligibleForActionEmail(snapshot);

        // Perform Keycloak composite/effective role + desiredGroups checks strictly outside any PostgreSQL transaction
        Set<String> targetRoles = targetUserGovernanceResolver.resolveTargetEffectiveRoles(
                caller.tenantRealm(), snapshot);
        roleGovernancePolicy.assertCanManageTargetLifecycle(
                caller.tenantRealm(), caller.directRoles(), targetRoles);

        ActionEmailResponse response = persistenceService.queueActionEmailTx(
                targetUserId,
                snapshot.getOptLockVersion(),
                true,
                actions,
                caller.subject().trim(),
                triggerType
        );
        OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        return response;
    }
}
