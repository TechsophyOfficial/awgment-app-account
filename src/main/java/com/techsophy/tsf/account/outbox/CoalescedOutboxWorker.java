package com.techsophy.tsf.account.outbox;

import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.keycloak.GroupReconcilePayload;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.tenant.TenantEntity;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.SmartLifecycle;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Scheduled and on-demand worker draining coalesced {@code tp_keycloak_outbox} queues in parallel
 * across active tenants on a bounded pool. Claims bounded batches inside short DB transactions and
 * performs all Keycloak Admin REST calls completely outside database transactions.
 */
@Slf4j
@Component
public class CoalescedOutboxWorker implements SmartLifecycle {

    private static final int MAX_FOLLOW_UP_PASSES = 3;
    private static final int DEFAULT_ACTION_EMAIL_LIFESPAN_SECONDS = 3600;
    private static final int POLL_CORE_THREADS = 4;
    private static final int POLL_MAX_THREADS = 8;
    private static final int POLL_QUEUE_CAPACITY = 128;

    private final OutboxStore outboxStore;
    private final UserRepository userRepository;
    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final GroupRepository groupRepository;
    private final KeycloakGroupSyncClient keycloakGroupSyncClient;
    private final TenantRepository tenantRepository;
    private final OutboxProperties outboxProperties;
    private final Executor pollExecutor;
    private final ExecutorService ownedPollExecutor;
    private final Set<String> tenantsInFlight = ConcurrentHashMap.newKeySet();
    private volatile boolean running = true;

    @Autowired
    public CoalescedOutboxWorker(
            OutboxStore outboxStore,
            UserRepository userRepository,
            KeycloakUserSyncClient keycloakUserSyncClient,
            ObjectProvider<GroupRepository> groupRepositoryProvider,
            ObjectProvider<KeycloakGroupSyncClient> keycloakGroupSyncClientProvider,
            TenantRepository tenantRepository,
            OutboxProperties outboxProperties) {
        this(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                groupRepositoryProvider != null ? groupRepositoryProvider.getIfAvailable() : null,
                keycloakGroupSyncClientProvider != null ? keycloakGroupSyncClientProvider.getIfAvailable() : null,
                tenantRepository,
                outboxProperties,
                createDefaultPollExecutor(),
                true
        );
    }

    CoalescedOutboxWorker(
            OutboxStore outboxStore,
            UserRepository userRepository,
            KeycloakUserSyncClient keycloakUserSyncClient,
            TenantRepository tenantRepository,
            OutboxProperties outboxProperties) {
        this(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                null,
                null,
                tenantRepository,
                outboxProperties,
                createDefaultPollExecutor(),
                true
        );
    }

    CoalescedOutboxWorker(
            OutboxStore outboxStore,
            UserRepository userRepository,
            KeycloakUserSyncClient keycloakUserSyncClient,
            TenantRepository tenantRepository,
            OutboxProperties outboxProperties,
            Executor pollExecutor) {
        this(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                null,
                null,
                tenantRepository,
                outboxProperties,
                pollExecutor,
                false
        );
    }

    CoalescedOutboxWorker(
            OutboxStore outboxStore,
            UserRepository userRepository,
            KeycloakUserSyncClient keycloakUserSyncClient,
            GroupRepository groupRepository,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            TenantRepository tenantRepository,
            OutboxProperties outboxProperties,
            Executor pollExecutor) {
        this(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                groupRepository,
                keycloakGroupSyncClient,
                tenantRepository,
                outboxProperties,
                pollExecutor,
                false
        );
    }

    private CoalescedOutboxWorker(
            OutboxStore outboxStore,
            UserRepository userRepository,
            KeycloakUserSyncClient keycloakUserSyncClient,
            GroupRepository groupRepository,
            KeycloakGroupSyncClient keycloakGroupSyncClient,
            TenantRepository tenantRepository,
            OutboxProperties outboxProperties,
            Executor pollExecutor,
            boolean ownsPollExecutor) {
        this.outboxStore = outboxStore;
        this.userRepository = userRepository;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.groupRepository = groupRepository;
        this.keycloakGroupSyncClient = keycloakGroupSyncClient;
        this.tenantRepository = tenantRepository;
        this.outboxProperties = outboxProperties;
        this.pollExecutor = pollExecutor;
        this.ownedPollExecutor = ownsPollExecutor && pollExecutor instanceof ExecutorService es ? es : null;
    }

    @Scheduled(fixedDelayString = "${awgment.outbox.poll-interval-ms:2000}")
    public void pollAllActiveTenants() {
        if (!outboxProperties.isWorkerEnabled() || !running) {
            return;
        }
        TenantContext.clear();
        try {
            List<TenantEntity> activeTenants = tenantRepository.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE);
            if (activeTenants == null || activeTenants.isEmpty()) {
                return;
            }
            List<CompletableFuture<Void>> futures = new ArrayList<>(activeTenants.size());
            for (TenantEntity tenant : activeTenants) {
                if (!running) {
                    break;
                }
                String tenantId = tenant.getTenantId();
                if (!tenantsInFlight.add(tenantId)) {
                    continue;
                }
                futures.add(CompletableFuture.runAsync(() -> {
                    try {
                        processTenantQueue(tenantId, outboxProperties.getBatchSize());
                    } catch (RuntimeException ex) {
                        log.warn("Outbox poll failed for tenant '{}': {}",
                                ProblemDetailFactory.sanitizeForLog(tenantId),
                                ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
                    } finally {
                        tenantsInFlight.remove(tenantId);
                        TenantContext.clear();
                    }
                }, pollExecutor));
            }
            long roundBudgetMs = Math.max(10 * 1000L, outboxProperties.getLeaseTtlSeconds() * 500L);
            if (!futures.isEmpty()) {
                try {
                    CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new))
                            .get(roundBudgetMs, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (Exception ignored) {
                    // Slow tenant continues cleanly on its worker while tenantsInFlight prevents duplicate polling
                }
            }
        } finally {
            TenantContext.clear();
        }
    }

    public int processTenantQueue(String tenantId, int batchSize) {
        TenantIdValidator.validate(tenantId);
        String previousTenant = TenantContext.getTenantId();
        TenantContext.setTenantId(tenantId);
        int totalProcessed = 0;
        try {
            outboxStore.measurePendingReconcileLagSeconds();
            Duration leaseTtl = Duration.ofSeconds(outboxProperties.getLeaseTtlSeconds());
            String workerId = outboxProperties.getWorkerId();
            int pass = 0;
            boolean followUpNeeded;
            do {
                followUpNeeded = false;
                List<ClaimedOutboxJob> claimed = outboxStore.claimNextJobs(batchSize, leaseTtl, workerId);
                if (claimed.isEmpty()) {
                    break;
                }
                for (ClaimedOutboxJob job : claimed) {
                    totalProcessed++;
                    boolean dirtyFollowUp = processClaimedJob(tenantId, job);
                    if (dirtyFollowUp) {
                        followUpNeeded = true;
                    }
                }
                pass++;
            } while (followUpNeeded && pass < MAX_FOLLOW_UP_PASSES);
            outboxStore.measurePendingReconcileLagSeconds();
            return totalProcessed;
        } finally {
            if (TenantContext.DEFAULT_TENANT.equals(previousTenant)) {
                TenantContext.clear();
            } else {
                TenantContext.setTenantId(previousTenant);
            }
        }
    }

    @Override
    public void start() {
        running = true;
    }

    @Override
    @PreDestroy
    public void stop() {
        running = false;
        if (ownedPollExecutor != null) {
            ownedPollExecutor.shutdown();
            try {
                if (!ownedPollExecutor.awaitTermination(15, TimeUnit.SECONDS)) {
                    ownedPollExecutor.shutdownNow();
                }
            } catch (InterruptedException ex) {
                ownedPollExecutor.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public int getPhase() {
        return Integer.MAX_VALUE - 100;
    }

    private boolean processClaimedJob(String tenantId, ClaimedOutboxJob claimed) {
        KeycloakOutboxEventEntity event = claimed.event();
        return switch (event.getJobType()) {
            case RECONCILE_USER -> processReconcileUser(tenantId, claimed);
            case SEND_ACTION_EMAIL -> {
                processSendActionEmail(tenantId, event);
                yield false;
            }
            case RECONCILE_GROUP -> processReconcileGroup(tenantId, claimed);
        };
    }

    private boolean processReconcileGroup(String tenantId, ClaimedOutboxJob claimed) {
        KeycloakOutboxEventEntity event = claimed.event();
        if (groupRepository == null || keycloakGroupSyncClient == null) {
            outboxStore.markRetryOrFailedWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    event.getAggregateId(),
                    event.getAggregateType(),
                    event.getJobType(),
                    "RECONCILE_GROUP handler is not configured."
            );
            return false;
        }

        GroupEntity group = groupRepository.findById(event.getAggregateId()).orElse(null);
        if (group == null) {
            outboxStore.markRetryOrFailedWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    event.getAggregateId(),
                    event.getAggregateType(),
                    event.getJobType(),
                    "Target group record not found for reconciliation."
            );
            return false;
        }

        GroupReconcilePayload payload = GroupReconcilePayload.from(group);
        try {
            ReconcileResult result = keycloakGroupSyncClient.reconcileGroup(tenantId, payload);
            if (result.fenced()) {
                GroupEntity latest = groupRepository.findById(event.getAggregateId()).orElse(null);
                if ((latest != null && latest.getSyncVersion() != null && latest.getSyncVersion() > payload.syncVersion())
                        || event.isDirty()
                        || (event.getTargetVersion() != null && event.getTargetVersion() > payload.syncVersion())) {
                    return outboxStore.releaseReconcileToPendingWithCas(event.getId(), event.getLeaseToken());
                }
                outboxStore.markRetryOrFailedWithCas(
                        event.getId(),
                        event.getLeaseToken(),
                        event.getAggregateId(),
                        event.getAggregateType(),
                        event.getJobType(),
                        "Fenced by higher awgment_sync_version in Keycloak."
                );
                return false;
            }
            CasCompletionResult completion = outboxStore.completeReconcileWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    group.getId(),
                    OutboxAggregateType.GROUP,
                    payload.syncVersion(),
                    result.keycloakSub(),
                    claimed.wasReclaimed(),
                    false
            );
            return completion.casUpdated() && completion.reQueuedBecauseDirty();
        } catch (RuntimeException ex) {
            outboxStore.markRetryOrFailedWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    event.getAggregateId(),
                    event.getAggregateType(),
                    event.getJobType(),
                    ex.getMessage()
            );
            return false;
        }
    }

    private boolean processReconcileUser(String tenantId, ClaimedOutboxJob claimed) {
        KeycloakOutboxEventEntity event = claimed.event();
        UserEntity user = userRepository.findById(event.getAggregateId()).orElse(null);
        if (user == null) {
            outboxStore.markRetryOrFailedWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    event.getAggregateId(),
                    event.getAggregateType(),
                    event.getJobType(),
                    "Target user record not found for reconciliation."
            );
            return false;
        }

        if (user.getStatus() == UserStatus.ERASED) {
            // An erased user must never be re-created in Keycloak. Cancel rather than complete: a completion would
            // re-queue the job forever whenever its target version is ahead of the (frozen) user version.
            outboxStore.cancelJobWithCas(event.getId(), event.getLeaseToken(), "User has been erased.");
            return false;
        }
        if (user.getIdentitySource() == IdentitySource.EXTERNAL_IDP
                && (user.getKeycloakSub() == null || user.getKeycloakSub().isBlank())) {
            // Pre-staged EXTERNAL_IDP users must await first brokered login (UC-AUTH-02 Path B);
            // creating an unlinked local KC user beforehand breaks First Broker Login with 409.
            CasCompletionResult completion = outboxStore.completeReconcileWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    user.getId(),
                    OutboxAggregateType.USER,
                    user.getSyncVersion(),
                    null,
                    claimed.wasReclaimed(),
                    false
            );
            return completion.casUpdated() && completion.reQueuedBecauseDirty();
        }

        UserReconcilePayload payload = UserReconcilePayload.from(user);
        try {
            ReconcileResult result = keycloakUserSyncClient.reconcileUser(tenantId, payload);
            if (result.fenced()) {
                UserEntity latest = userRepository.findById(event.getAggregateId()).orElse(null);
                if ((latest != null && latest.getSyncVersion() != null && latest.getSyncVersion() > payload.syncVersion())
                        || event.isDirty()
                        || (event.getTargetVersion() != null && event.getTargetVersion() > payload.syncVersion())) {
                    return outboxStore.releaseReconcileToPendingWithCas(event.getId(), event.getLeaseToken());
                }
                outboxStore.markRetryOrFailedWithCas(
                        event.getId(),
                        event.getLeaseToken(),
                        event.getAggregateId(),
                        event.getAggregateType(),
                        event.getJobType(),
                        "Fenced by higher awgment_sync_version in Keycloak."
                );
                return false;
            }
            CasCompletionResult completion = outboxStore.completeReconcileWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    user.getId(),
                    OutboxAggregateType.USER,
                    payload.syncVersion(),
                    result.keycloakSub(),
                    claimed.wasReclaimed(),
                    false
            );
            return completion.casUpdated() && completion.reQueuedBecauseDirty();
        } catch (RuntimeException ex) {
            outboxStore.markRetryOrFailedWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    event.getAggregateId(),
                    event.getAggregateType(),
                    event.getJobType(),
                    ex.getMessage()
            );
            return false;
        }
    }

    private void processSendActionEmail(String tenantId, KeycloakOutboxEventEntity event) {
        UserEntity user = userRepository.findById(event.getAggregateId()).orElse(null);
        if (user == null
                || user.getStatus() != UserStatus.ACTIVE
                || user.getIdentitySource() != IdentitySource.KEYCLOAK_LOCAL) {
            outboxStore.cancelActionEmailWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    "User is not an ACTIVE KEYCLOAK_LOCAL account."
            );
            return;
        }
        if (user.getSyncStatus() == SyncStatus.SYNC_FAILED) {
            outboxStore.cancelActionEmailWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    "User Keycloak reconciliation is in SYNC_FAILED state."
            );
            return;
        }
        int lifespanSeconds = extractLifespan(event.getPayload());
        if (event.getCreatedOn() != null
                && event.getCreatedOn().plusSeconds(lifespanSeconds).isBefore(java.time.Instant.now())) {
            outboxStore.cancelActionEmailWithCas(
                    event.getId(),
                    event.getLeaseToken(),
                    "Action email request expired before delivery."
            );
            return;
        }
        if (user.getKeycloakSub() == null
                || user.getKeycloakSub().isBlank()
                || user.getSyncStatus() == SyncStatus.PENDING_SYNC) {
            Duration deferDelay = Duration.ofMillis(Math.max(500L, outboxProperties.getPollIntervalMs()));
            outboxStore.deferActionEmailWithCas(event.getId(), event.getLeaseToken(), deferDelay);
            return;
        }

        boolean stampedDispatched = outboxStore.markActionEmailDispatchedWithCas(
                event.getId(), event.getLeaseToken());
        if (!stampedDispatched) {
            return;
        }
        if (!outboxProperties.isActionEmailDeliveryEnabled()) {
            log.warn("Action email delivery is disabled (awgment.outbox.action-email-delivery-enabled=false); "
                            + "marked outboxId={} for userId={} DISPATCHED without SMTP delivery.",
                    event.getId(), user.getId());
            return;
        }

        List<String> actions = extractActions(event.getPayload());
        try {
            keycloakUserSyncClient.sendActionEmail(tenantId, user.getKeycloakSub(), actions, lifespanSeconds);
        } catch (RuntimeException ex) {
            outboxStore.markActionEmailAmbiguousFailure(event.getId(), ex.getMessage());
        }
    }

    private static ExecutorService createDefaultPollExecutor() {
        AtomicInteger counter = new AtomicInteger(1);
        return new ThreadPoolExecutor(
                POLL_CORE_THREADS,
                POLL_MAX_THREADS,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(POLL_QUEUE_CAPACITY),
                runnable -> {
                    Thread thread = new Thread(runnable, "awgment-outbox-poll-" + counter.getAndIncrement());
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.CallerRunsPolicy()
        );
    }

    private static List<String> extractActions(Map<String, Object> payload) {
        if (payload == null) {
            return List.of("UPDATE_PASSWORD");
        }
        Object raw = payload.get("actions");
        if (!(raw instanceof Collection<?> collection)) {
            return List.of("UPDATE_PASSWORD");
        }
        List<String> actions = new ArrayList<>();
        for (Object item : collection) {
            if (item != null && !String.valueOf(item).isBlank()) {
                actions.add(String.valueOf(item).trim());
            }
        }
        return actions.isEmpty() ? List.of("UPDATE_PASSWORD") : List.copyOf(actions);
    }

    private static int extractLifespan(Map<String, Object> payload) {
        if (payload == null) {
            return DEFAULT_ACTION_EMAIL_LIFESPAN_SECONDS;
        }
        Object raw = payload.get("lifespanSeconds");
        if (raw instanceof Number num && num.intValue() > 0) {
            return num.intValue();
        }
        return DEFAULT_ACTION_EMAIL_LIFESPAN_SECONDS;
    }
}
