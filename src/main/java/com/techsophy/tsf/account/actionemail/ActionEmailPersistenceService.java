package com.techsophy.tsf.account.actionemail;

import com.techsophy.tsf.account.actionemail.dto.ActionEmailResponse;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxStore;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserEntityGuards;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.persistence.LockTimeoutException;
import jakarta.persistence.PessimisticLockException;
import org.springframework.dao.ConcurrencyFailureException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Single-transaction PostgreSQL persistence boundary for rate-limited, at-most-once
 * Keycloak action-email queuing ({@code UC-KC-05..07}). Serializes per-user cooldown checks
 * via {@link UserRepository#findByIdForUpdate(Long)} with zero network I/O inside transactions.
 */
@Service
public class ActionEmailPersistenceService {

    private final UserRepository userRepository;
    private final OutboxStore outboxStore;
    private final OutboxProperties outboxProperties;
    private final SecurityAuditService securityAuditService;

    public ActionEmailPersistenceService(
            UserRepository userRepository,
            OutboxStore outboxStore,
            OutboxProperties outboxProperties,
            SecurityAuditService securityAuditService) {
        this.userRepository = userRepository;
        this.outboxStore = outboxStore;
        this.outboxProperties = outboxProperties;
        this.securityAuditService = securityAuditService;
    }

    @Transactional
    public ActionEmailResponse queueActionEmailTx(
            Long userId,
            List<String> actions,
            String actorSubject,
            String triggerType) {
        return queueActionEmailTx(userId, null, false, actions, actorSubject, triggerType);
    }

    @Transactional
    public ActionEmailResponse queueActionEmailTx(
            Long userId,
            Long expectedVersion,
            boolean enforceVersionMatch,
            List<String> actions,
            String actorSubject,
            String triggerType) {
        try {
            return queueActionEmailInternal(
                    userId, expectedVersion, enforceVersionMatch, actions, actorSubject, triggerType);
        } catch (DataIntegrityViolationException
                 | ConcurrencyFailureException
                 | PessimisticLockException
                 | LockTimeoutException ex) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Action email request conflicted with a concurrent modification. Please retry."
            );
        }
    }

    private ActionEmailResponse queueActionEmailInternal(
            Long userId,
            Long expectedVersion,
            boolean enforceVersionMatch,
            List<String> actions,
            String actorSubject,
            String triggerType) {
        UserEntity user = userRepository.findByIdForUpdate(userId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + userId + "' was not found."
                ));
        UserEntityGuards.assertNotSystemUser(
                user, "The seeded system user cannot receive password or invite emails.");
        if (enforceVersionMatch && !Objects.equals(expectedVersion, user.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        assertEligibleForActionEmail(user);

        long cooldownSeconds = outboxProperties.getActionEmailCooldownSeconds();
        int lifespanSeconds = outboxProperties.getActionEmailLifespanSeconds();
        Instant now = Instant.now();
        Instant lastSentAt = user.getLastActionEmailAt();
        if (lastSentAt != null) {
            Instant nextAllowedAt = lastSentAt.plusSeconds(cooldownSeconds);
            if (nextAllowedAt.isAfter(now)) {
                long remainingMillis = Duration.between(now, nextAllowedAt).toMillis();
                long retryAfter = Math.max(1L, (remainingMillis + 999L) / 1000L);
                throw ApiException.rateLimited(
                        "Please wait before requesting another action email.",
                        retryAfter
                );
            }
        }

        user.setLastActionEmailAt(now);
        user.setUpdatedBy(actorSubject);
        userRepository.saveAndFlush(user);

        long outboxEventId = outboxStore.enqueueActionEmail(user.getId(), actions, lifespanSeconds);
        Long actorUserId = resolveActorUserId(user, actorSubject, triggerType);

        securityAuditService.record(
                "ACTION_EMAIL_QUEUED",
                "USER",
                String.valueOf(user.getId()),
                AuditOutcome.SUCCESS,
                actorSubject,
                actorUserId,
                Map.of(
                        "trigger", triggerType,
                        "actions", actions,
                        "outboxEventId", outboxEventId,
                        "lifespanSeconds", lifespanSeconds
                )
        );

        return new ActionEmailResponse(
                user.getId(),
                outboxEventId,
                actions,
                OutboxStatus.PENDING,
                cooldownSeconds,
                lifespanSeconds
        );
    }

    private Long resolveActorUserId(UserEntity targetUser, String actorSubject, String triggerType) {
        if ("CHANGE_PASSWORD".equals(triggerType)) {
            return targetUser.getId();
        }
        if (actorSubject == null || actorSubject.isBlank()) {
            return null;
        }
        return userRepository.findByKeycloakSub(actorSubject.trim())
                .map(UserEntity::getId)
                .orElse(null);
    }

    static void assertEligibleForActionEmail(UserEntity user) {
        if (user.getIdentitySource() != IdentitySource.KEYCLOAK_LOCAL) {
            throw new ApiException(
                    ApiErrorCode.PASSWORD_MANAGED_BY_EXTERNAL_IDP,
                    "Password management is delegated to the external identity provider."
            );
        }
        if (user.getStatus() != UserStatus.ACTIVE) {
            throw new ApiException(
                    ApiErrorCode.INVALID_STATE_TRANSITION,
                    "Action emails can only be requested for ACTIVE accounts; current status is "
                            + user.getStatus() + "."
            );
        }
    }
}
