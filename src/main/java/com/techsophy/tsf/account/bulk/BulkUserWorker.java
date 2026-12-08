package com.techsophy.tsf.account.bulk;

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
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.EnumSet;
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
                processChunk(tenantId, batch);
            }
        } finally {
            TenantContext.clear();
        }
    }

    private void processChunk(String tenantId, BulkBatchEntity batch) {
        List<BulkUserEntity> claimed = writer.claim(batch.getDocumentId());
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
            // Temporary problem such as Keycloak being down: nothing was created, try again later
            writer.release(claimed);
            throw ex;
        }

        List<BulkRowWriter.Provisioned> toImport = new ArrayList<>();
        for (int i = 0; i < claimed.size(); i++) {
            BulkUserEntity row = claimed.get(i);
            BulkRowValidator.Result result = results.get(i);
            try {
                if (result.error() != null) {
                    writer.fail(row, result.error());
                } else if (result.request().identitySource() == IdentitySource.KEYCLOAK_LOCAL
                        && keycloak.accountExists(
                                tenantId, result.request().userName(), result.request().emailId())) {
                    writer.fail(row, "An account with this userName or emailId already exists in Keycloak.");
                } else {
                    BulkRowWriter.Provisioned created = writer.provision(row, result.request(), operator.subject());
                    if (created != null && created.job() != null) {
                        toImport.add(created);
                    }
                }
            } catch (DataIntegrityViolationException ex) {
                writer.fail(row, "A user with this userName, emailId or mobileNumber already exists.");
            } catch (ApiException ex) {
                writer.fail(row, ex.getMessage());
            } catch (RuntimeException ex) {
                log.warn("Bulk row {} will be retried: {}",
                        row.getId(), ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
                writer.release(List.of(row));
            }
        }
        importIntoKeycloak(tenantId, toImport);
        writer.refreshBatchStatus(batch.getDocumentId());
        // External-IdP users and action emails are handled by the ordinary outbox worker
        outbox.dispatchPendingBatchAsync(tenantId, 1);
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
        Set<String> roles = keycloak.fetchUserEffectiveRoles(tenantId, operator.getKeycloakSub());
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
