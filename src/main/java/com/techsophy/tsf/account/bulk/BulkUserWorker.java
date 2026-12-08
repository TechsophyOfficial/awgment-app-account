package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns staged rows into users, one chunk per upload per poll. Users are committed first, then created in
 * Keycloak with one partial import; if that fails the ordinary outbox sync retries them one by one.
 */
@Slf4j
@Component
public class BulkUserWorker {

    private static final Set<String> CREATE_ROLES =
            Set.of("awgment-account-create-or-update", "awgment-account-all");
    static final int MAX_ATTEMPTS = 5;
    private static final int DISPATCH_ITERATIONS = 10;
    private static final String GAVE_UP = "Could not be processed after " + MAX_ATTEMPTS + " attempts.";

    private final BulkBatchRepository batches;
    private final BulkRowWriter writer;
    private final BulkRowValidator validator;
    private final UserRepository users;
    private final KeycloakUserSyncClient keycloak;
    private final OutboxService outbox;
    private final TenantRepository tenants;
    private final boolean enabled;
    private volatile boolean ready;

    public BulkUserWorker(BulkBatchRepository batches, BulkRowWriter writer, BulkRowValidator validator,
                          UserRepository users, KeycloakUserSyncClient keycloak, OutboxService outbox,
                          TenantRepository tenants,
                          @Value("${awgment.bulk.worker-enabled:${awgment.outbox.worker-enabled:true}}")
                          boolean enabled) {
        this.batches = batches;
        this.writer = writer;
        this.validator = validator;
        this.users = users;
        this.keycloak = keycloak;
        this.outbox = outbox;
        this.tenants = tenants;
        this.enabled = enabled;
    }

    /** Tenant schema migrations run during startup; polling before they finish would hit missing tables. */
    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        ready = true;
    }

    @Scheduled(fixedDelayString = "${awgment.bulk.poll-interval-ms:2000}")
    public void poll() {
        if (!enabled || !ready) {
            return;
        }
        TenantContext.clear();
        for (var tenant : tenants.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE)) {
            try {
                processTenant(tenant.getTenantId());
            } catch (RuntimeException ex) {
                log.warn("Bulk processing failed for tenant '{}': {}",
                        ProblemDetailFactory.sanitizeForLog(tenant.getTenantId()),
                        ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            }
        }
    }

    public void processTenant(String tenantId) {
        TenantContext.setTenantId(tenantId);
        try {
            for (BulkBatchEntity batch : batches.findByStatusInOrderByCreatedAtAsc(
                    EnumSet.of(BulkBatchStatus.QUEUED, BulkBatchStatus.IN_PROGRESS))) {
                try {
                    processChunk(tenantId, batch);
                } catch (RuntimeException ex) {
                    // one broken upload must not starve the others
                    log.warn("Bulk upload {} will be retried: {}", batch.getDocumentId(),
                            ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
                }
            }
        } finally {
            TenantContext.clear();
        }
    }

    private void processChunk(String tenantId, BulkBatchEntity batch) {
        List<BulkUserEntity> claimed = recoverCreated(writer.claim(batch.getDocumentId()));
        if (claimed.isEmpty()) {
            writer.refreshBatchStatus(batch.getDocumentId());
            return;
        }
        List<BulkRowValidator.Result> results;
        CallerPrincipal operator;
        try {
            operator = liveOperator(tenantId, batch.getOperatorId());
            if (operator == null) {
                writer.cancelRevoked(batch.getDocumentId());
                return;
            }
            Map<Integer, Map<String, String>> raw = new LinkedHashMap<>();
            claimed.forEach(row -> raw.put(row.getRowNumber(), values(row)));
            results = validator.validate(raw, operator);
        } catch (RuntimeException ex) {
            claimed.forEach(row -> retryLater(row, ex));
            writer.refreshBatchStatus(batch.getDocumentId());
            throw ex;
        }

        // Every slow Keycloak lookup happens here, before any outbox lease is taken
        Map<BulkUserEntity, BulkRowValidator.Result> ready = new LinkedHashMap<>();
        RuntimeException outage = null;
        for (int i = 0; i < claimed.size(); i++) {
            BulkUserEntity row = claimed.get(i);
            BulkRowValidator.Result result = results.get(i);
            try {
                if (result.error() != null) {
                    writer.fail(row, result.error());
                } else if (outage != null) {
                    retryLater(row, outage);
                } else if (result.request().identitySource() == IdentitySource.KEYCLOAK_LOCAL
                        && keycloak.accountExists(
                                tenantId, result.request().userName(), result.request().emailId())) {
                    writer.fail(row, "An account with this userName or emailId already exists in Keycloak.");
                } else {
                    ready.put(row, result);
                }
            } catch (RuntimeException ex) {
                if (isOutage(ex)) {
                    outage = ex;
                }
                retryLater(row, ex);
            }
        }

        List<BulkRowWriter.Provisioned> toImport = new ArrayList<>();
        ready.forEach((row, result) -> {
            try {
                BulkRowWriter.Provisioned created = writer.provision(row, result.request(), operator.subject());
                if (created != null && created.job() != null) {
                    toImport.add(created);
                }
            } catch (DataIntegrityViolationException ex) {
                writer.fail(row, "A user with this userName, emailId or mobileNumber already exists.");
            } catch (ApiException ex) {
                writer.fail(row, ex.getMessage());
            } catch (RuntimeException ex) {
                retryLater(row, ex);
            }
        });
        importIntoKeycloak(tenantId, toImport);
        writer.refreshBatchStatus(batch.getDocumentId());
        // External-IdP users and action emails are handled by the ordinary outbox worker
        outbox.dispatchPendingBatchAsyncSafely(tenantId, DISPATCH_ITERATIONS);
    }

    /** Rows whose user was already committed are completed first, so a replay is never reported as a duplicate. */
    private List<BulkUserEntity> recoverCreated(List<BulkUserEntity> claimed) {
        if (claimed.isEmpty()) {
            return claimed;
        }
        Map<String, Long> created = new HashMap<>();
        users.findByProvisioningKeyIn(claimed.stream().map(BulkUserEntity::getProvisioningKey).toList())
                .forEach(user -> created.put(user.getProvisioningKey(), user.getId()));
        List<BulkUserEntity> remaining = new ArrayList<>(claimed.size());
        for (BulkUserEntity row : claimed) {
            Long userId = created.get(row.getProvisioningKey());
            if (userId != null) {
                writer.complete(row, userId);
            } else if (row.getAttemptCount() > MAX_ATTEMPTS) {
                writer.fail(row, GAVE_UP);
            } else {
                remaining.add(row);
            }
        }
        return remaining;
    }

    /** An outage costs the row nothing; any other repeated failure eventually fails it. */
    private void retryLater(BulkUserEntity row, RuntimeException ex) {
        log.warn("Bulk row {} not processed: {}", row.getId(),
                ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        if (isOutage(ex)) {
            writer.release(row, false);
        } else if (row.getAttemptCount() >= MAX_ATTEMPTS) {
            writer.fail(row, GAVE_UP);
        } else {
            writer.release(row, true);
        }
    }

    private static boolean isOutage(RuntimeException ex) {
        return ex instanceof TransientDataAccessException
                || ex instanceof ApiException api
                && api.errorCode() == ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR;
    }

    private void importIntoKeycloak(String tenantId, List<BulkRowWriter.Provisioned> created) {
        if (created.isEmpty()) {
            return;
        }
        Map<Long, String> imported = Map.of();
        try {
            imported = keycloak.importUsers(
                    tenantId, created.stream().map(c -> UserReconcilePayload.from(c.user())).toList());
        } catch (RuntimeException ex) {
            log.warn("Keycloak partial import failed; falling back to per-user sync: {}",
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
        for (BulkRowWriter.Provisioned c : created) {
            String sub = imported.get(c.user().getId());
            if (sub != null) {
                outbox.completeUserReconcileWithCas(c.job().event().getId(), c.job().event().getLeaseToken(),
                        c.user().getId(), 1L, sub, false, false);
            } else {
                outbox.releaseUserReconcileToPending(c.job().event().getId(), c.job().event().getLeaseToken());
            }
        }
    }

    /** The operator as they are now, or null if they may no longer create users. */
    CallerPrincipal liveOperator(String tenantId, Long operatorId) {
        UserEntity operator = users.findById(operatorId)
                .filter(u -> u.getStatus() == UserStatus.ACTIVE && u.getKeycloakSub() != null)
                .orElse(null);
        if (operator == null) {
            return null;
        }
        // same authority an HTTP request would carry: enabled account, roles of the trusted client only
        Set<String> roles = keycloak.fetchEnabledUserClientRoles(tenantId, operator.getKeycloakSub());
        if (roles.stream().noneMatch(CREATE_ROLES::contains)) {
            return null;
        }
        return new CallerPrincipal(operator.getKeycloakSub(), tenantId, roles, false);
    }

    private static Map<String, String> values(BulkUserEntity row) {
        Map<String, String> values = new LinkedHashMap<>();
        row.getUserData().forEach((key, value) -> values.put(key, String.valueOf(value)));
        return values;
    }
}
