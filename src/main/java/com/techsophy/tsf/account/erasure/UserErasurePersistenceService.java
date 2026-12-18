package com.techsophy.tsf.account.erasure;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.acl.AclEntity;
import com.techsophy.tsf.account.acl.AclRepository;
import com.techsophy.tsf.account.acl.AclRule;
import com.techsophy.tsf.account.acl.AclRuleType;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.bulk.BulkUserEntity;
import com.techsophy.tsf.account.bulk.BulkUserRepository;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxAggregateType;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Transactional steps of the right-to-erasure flow. Each method is one transaction.
 *
 * <p>Erasing a user keeps the {@code tp_user} row (so numeric ids used elsewhere stay valid) but clears every
 * personal field, frees the unique login keys, scrubs uploaded bulk rows and queued outbox payloads, and replaces the
 * user name inside ACL rules with a placeholder. Audit entries are not touched: they hold no personal data.</p>
 */
@Service
public class UserErasurePersistenceService {

    private static final String ERASED_BY = "system:erasure";
    private static final String ERASED_EMAIL_DOMAIN = "@erased.invalid";
    private static final int MAX_ERROR_LENGTH = 500;

    private final UserErasureRequestRepository requests;
    private final UserRepository users;
    private final BulkUserRepository bulkUsers;
    private final KeycloakOutboxRepository outbox;
    private final AclRepository acls;
    private final SecurityAuditService audit;
    private final IdGeneratorImpl idGenerator;
    private final Clock clock;

    public UserErasurePersistenceService(
            UserErasureRequestRepository requests,
            UserRepository users,
            BulkUserRepository bulkUsers,
            KeycloakOutboxRepository outbox,
            AclRepository acls,
            SecurityAuditService audit,
            IdGeneratorImpl idGenerator,
            Clock clock) {
        this.requests = requests;
        this.users = users;
        this.bulkUsers = bulkUsers;
        this.outbox = outbox;
        this.acls = acls;
        this.audit = audit;
        this.idGenerator = idGenerator;
        this.clock = clock;
    }

    /** Records a new request that becomes due after {@code coolingOff}. */
    @Transactional
    public UserErasureRequestEntity createRequestTx(Long userId, String requestedBy, Duration coolingOff) {
        Instant now = Instant.now(clock);
        UserErasureRequestEntity request = new UserErasureRequestEntity();
        request.setId(idGenerator.nextId().longValue());
        request.setUserId(userId);
        request.setStatus(UserErasureStatus.SCHEDULED);
        request.setRequestedBy(requestedBy);
        request.setRequestedAt(now);
        request.setScheduledFor(now.plus(coolingOff));
        UserErasureRequestEntity saved = requests.saveAndFlush(request);
        audit.record("USER_ERASURE_REQUESTED", "USER", String.valueOf(userId), AuditOutcome.SUCCESS,
                requestedBy, null, Map.of("requestId", saved.getId(), "scheduledFor", saved.getScheduledFor().toString()));
        return saved;
    }

    /** Cancels a request that is still in its cooling-off period. The user stays DISABLED. */
    @Transactional
    public UserErasureRequestEntity cancelTx(Long userId, String cancelledBy) {
        UserErasureRequestEntity request = requests.findFirstByUserIdOrderByRequestedAtDesc(userId)
                .orElseThrow(() -> notFound(userId));
        UserErasureRequestEntity locked = requests.findByIdForUpdate(request.getId()).orElseThrow(() -> notFound(userId));
        if (locked.getStatus() == UserErasureStatus.CANCELLED) {
            return locked;
        }
        if (locked.getStatus() != UserErasureStatus.SCHEDULED) {
            throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION,
                    "Erasure has already started and can no longer be cancelled.");
        }
        locked.setStatus(UserErasureStatus.CANCELLED);
        locked.setCancelledBy(cancelledBy);
        locked.setCancelledAt(Instant.now(clock));
        UserErasureRequestEntity saved = requests.saveAndFlush(locked);
        audit.record("USER_ERASURE_CANCELLED", "USER", String.valueOf(userId), AuditOutcome.SUCCESS,
                cancelledBy, null, Map.of("requestId", saved.getId()));
        return saved;
    }

    @Transactional(readOnly = true)
    public UserErasureRequestEntity latestRequest(Long userId) {
        return requests.findFirstByUserIdOrderByRequestedAtDesc(userId).orElseThrow(() -> notFound(userId));
    }

    @Transactional(readOnly = true)
    public boolean hasOpenRequest(Long userId) {
        return requests.existsByUserIdAndStatusIn(
                userId, EnumSet.of(UserErasureStatus.SCHEDULED, UserErasureStatus.ANONYMISED));
    }

    /**
     * Clears the user's personal data. Does nothing unless the request is still SCHEDULED and due, so a replica that
     * lost the race, or a request cancelled in the meantime, is left alone.
     *
     * @return {@code true} if this call anonymised the user
     */
    @Transactional
    public boolean anonymiseTx(Long requestId) {
        UserErasureRequestEntity request = requests.findByIdForUpdate(requestId).orElse(null);
        if (request == null || request.getStatus() != UserErasureStatus.SCHEDULED
                || request.getScheduledFor().isAfter(Instant.now(clock))) {
            return false;
        }
        Optional<UserEntity> found = users.findById(request.getUserId());
        if (found.isEmpty()) {
            // Nothing left to anonymise; go straight to done.
            request.setStatus(UserErasureStatus.COMPLETED);
            request.setCompletedAt(Instant.now(clock));
            requests.saveAndFlush(request);
            return true;
        }
        UserEntity user = found.get();
        String oldUserName = user.getUserName();
        String oldSub = user.getKeycloakSub();

        request.setKeycloakSub(oldSub);
        request.setStatus(UserErasureStatus.ANONYMISED);
        request.setAnonymisedAt(Instant.now(clock));
        requests.saveAndFlush(request);

        anonymiseUser(user, oldSub);
        scrubBulkRows(user.getId());
        scrubOutbox(user.getId());
        replaceUserNameInAcls(oldUserName, user.getUserName());

        audit.record("USER_ERASED", "USER", String.valueOf(user.getId()), AuditOutcome.SUCCESS,
                request.getRequestedBy(), null, Map.of("requestId", request.getId()));
        return true;
    }

    /** Marks the Keycloak user as deleted and drops the subject reference. */
    @Transactional
    public void completeTx(Long requestId) {
        requests.findByIdForUpdate(requestId).ifPresent(request -> {
            if (request.getStatus() == UserErasureStatus.COMPLETED) {
                return;
            }
            request.setStatus(UserErasureStatus.COMPLETED);
            request.setCompletedAt(Instant.now(clock));
            request.setKeycloakSub(null);
            request.setLastError(null);
            requests.saveAndFlush(request);
        });
    }

    @Transactional
    public void recordFailureTx(Long requestId, String message) {
        requests.findByIdForUpdate(requestId).ifPresent(request -> {
            request.setAttemptCount(request.getAttemptCount() + 1);
            String text = message == null ? "unknown error" : message;
            request.setLastError(text.length() > MAX_ERROR_LENGTH ? text.substring(0, MAX_ERROR_LENGTH) : text);
            requests.saveAndFlush(request);
        });
    }

    private void anonymiseUser(UserEntity user, String oldSub) {
        long id = user.getId();
        user.setUserName("erased-" + id);
        user.setEmailId("erased-" + id + ERASED_EMAIL_DOMAIN);
        user.setFirstName(null);
        user.setLastName(null);
        user.setMobileNumber(null);
        user.setDepartment(null);
        user.setTimezone(null);
        user.setLocale("en");
        user.setSelfServicePreferences(new LinkedHashMap<>());
        user.setAttributes(new LinkedHashMap<>());
        user.setIdpAlias(null);
        user.setKeycloakSub(null);
        user.setProvisioningKey(null);
        user.setDesiredRoles(null);
        user.setDesiredGroups(null);
        user.setApprovalAttestation(null);
        user.setRejectionReason(null);
        user.setEmailVerifiedAtStaging(false);
        user.setIdpVerifiedAtStaging(false);
        user.setUpdatedBy(ERASED_BY);
        user.setStatus(UserStatus.ERASED);
        user.setSyncStatus(SyncStatus.SYNCED);
        long next = (user.getSyncVersion() == null ? 0L : user.getSyncVersion()) + 1;
        user.setSyncVersion(next);
        user.setSyncedVersion(next);
        users.saveAndFlush(user);
        if (oldSub != null) {
            users.clearCreatedByIfSubject(user.getId(), oldSub);
        }
    }

    private void scrubBulkRows(Long userId) {
        for (BulkUserEntity row : bulkUsers.findByCreatedUserId(userId)) {
            row.setUserData(new LinkedHashMap<>());
            row.setErrorMessage(null);
            bulkUsers.save(row);
        }
    }

    /** Drops queued payloads and stops pending Keycloak sync for the user, so it cannot be re-created. */
    private void scrubOutbox(Long userId) {
        for (KeycloakOutboxEventEntity job : outbox.findByAggregateTypeAndAggregateId(OutboxAggregateType.USER, userId)) {
            job.setPayload(null);
            job.setLastError(null);
            if (job.getStatus() == OutboxStatus.PENDING || job.getStatus() == OutboxStatus.IN_PROGRESS
                    || job.getStatus() == OutboxStatus.FAILED) {
                job.setStatus(OutboxStatus.CANCELLED);
                job.setLeaseToken(null);
            }
            outbox.save(job);
        }
    }

    /** Keeps ACL rules valid (a USERS rule must not become empty) while removing the real user name. */
    private void replaceUserNameInAcls(String oldUserName, String placeholder) {
        if (oldUserName == null || oldUserName.isBlank()) {
            return;
        }
        for (AclEntity acl : acls.findAll()) {
            boolean changed = false;
            changed |= replaceIn(acl.getReadPermissions(), oldUserName, placeholder);
            changed |= replaceIn(acl.getUpdatePermissions(), oldUserName, placeholder);
            changed |= replaceIn(acl.getDeletePermissions(), oldUserName, placeholder);
            if (changed) {
                acl.setUpdatedBy(ERASED_BY);
                acls.save(acl);
            }
        }
    }

    private static boolean replaceIn(List<AclRule> rules, String oldUserName, String placeholder) {
        if (rules == null) {
            return false;
        }
        boolean changed = false;
        for (int i = 0; i < rules.size(); i++) {
            AclRule rule = rules.get(i);
            if (rule.ruleType() != AclRuleType.USERS || rule.data() == null) {
                continue;
            }
            List<String> data = new ArrayList<>(rule.data().size());
            boolean ruleChanged = false;
            for (String entry : rule.data()) {
                if (entry != null && entry.equalsIgnoreCase(oldUserName)) {
                    data.add(placeholder);
                    ruleChanged = true;
                } else {
                    data.add(entry);
                }
            }
            if (ruleChanged) {
                rules.set(i, new AclRule(rule.decision(), rule.ruleType(), data, rule.additionalDetails()));
                changed = true;
            }
        }
        return changed;
    }

    private static ApiException notFound(Long userId) {
        return new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND,
                "No erasure request was found for user '" + Objects.toString(userId) + "'.");
    }
}
