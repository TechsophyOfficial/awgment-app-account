package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;

/**
 * Runs due erasure requests in every active tenant: anonymise the user in PostgreSQL first, then delete the Keycloak
 * user. A Keycloak failure is retried on the next poll; the request stays ANONYMISED until it succeeds.
 */
@Component
public class UserErasureWorker {

    private static final Logger log = LoggerFactory.getLogger(UserErasureWorker.class);
    private static final int BATCH_SIZE = 20;

    private final UserErasureRequestRepository requests;
    private final UserErasurePersistenceService persistence;
    private final KeycloakUserSyncClient keycloak;
    private final TenantRepository tenants;
    private final boolean enabled;
    private final Clock clock;
    private volatile boolean ready;

    public UserErasureWorker(
            UserErasureRequestRepository requests,
            UserErasurePersistenceService persistence,
            KeycloakUserSyncClient keycloak,
            TenantRepository tenants,
            @Value("${awgment.erasure.worker-enabled:${awgment.outbox.worker-enabled:true}}") boolean enabled,
            Clock clock) {
        this.requests = requests;
        this.persistence = persistence;
        this.keycloak = keycloak;
        this.tenants = tenants;
        this.enabled = enabled;
        this.clock = clock;
    }

    /** Tenant schema migrations run during startup; polling earlier would hit missing tables. */
    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        ready = true;
    }

    @Scheduled(fixedDelayString = "${awgment.erasure.poll-interval-ms:60000}")
    public void poll() {
        if (!enabled || !ready) {
            return;
        }
        TenantContext.clear();
        for (var tenant : tenants.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE)) {
            try {
                processTenant(tenant.getTenantId());
            } catch (RuntimeException ex) {
                log.warn("Erasure processing failed for tenant '{}': {}",
                        ProblemDetailFactory.sanitizeForLog(tenant.getTenantId()),
                        ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            }
        }
    }

    public void processTenant(String tenantId) {
        TenantContext.setTenantId(tenantId);
        try {
            for (UserErasureRequestEntity due : requests.findDue(
                    UserErasureStatus.SCHEDULED, Instant.now(clock), PageRequest.of(0, BATCH_SIZE))) {
                try {
                    persistence.anonymiseTx(due.getId());
                } catch (RuntimeException ex) {
                    fail(due.getId(), ex);
                }
            }
            for (UserErasureRequestEntity pending : requests.findByStatusOrderByAnonymisedAtAsc(
                    UserErasureStatus.ANONYMISED, PageRequest.of(0, BATCH_SIZE))) {
                try {
                    keycloak.deleteUser(tenantId, pending.getKeycloakSub());
                    persistence.completeTx(pending.getId());
                } catch (RuntimeException ex) {
                    fail(pending.getId(), ex);
                }
            }
        } finally {
            TenantContext.clear();
        }
    }

    private void fail(Long requestId, RuntimeException ex) {
        log.warn("Erasure request {} will be retried: {}", requestId,
                ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        try {
            persistence.recordFailureTx(requestId, ex.getMessage());
        } catch (RuntimeException recordFailure) {
            log.warn("Could not record the failure of erasure request {}", requestId);
        }
    }
}
