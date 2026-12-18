package com.techsophy.tsf.account.outbox;

import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.keycloak.GroupReconcilePayload;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.tenant.TenantEntity;
import com.techsophy.tsf.account.tenant.TenantLookupService;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CoalescedOutboxWorkerTest {

    private OutboxStore outboxStore;
    private UserRepository userRepository;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private TenantRepository tenantRepository;
    private OutboxProperties outboxProperties;
    private CoalescedOutboxWorker worker;
    private OutboxService outboxService;

    @BeforeEach
    void setUp() {
        TenantContext.clear();
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TransactionSynchronizationManager.setActualTransactionActive(false);

        outboxStore = mock(OutboxStore.class);
        userRepository = mock(UserRepository.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        tenantRepository = mock(TenantRepository.class);
        outboxProperties = new OutboxProperties();
        outboxProperties.setBatchSize(20);
        outboxProperties.setLeaseTtlSeconds(60);
        outboxProperties.setPollIntervalMs(2000L);
        outboxProperties.setWorkerId("worker-unit");

        worker = new CoalescedOutboxWorker(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                tenantRepository,
                outboxProperties,
                (Executor) Runnable::run
        );
        outboxService = new OutboxService(outboxStore, worker, outboxProperties, Runnable::run);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    @Test
    void pollAllActiveTenantsShouldRespectWorkerFlagIsolateFailuresAndAlwaysClearTenantContext() {
        outboxProperties.setWorkerEnabled(false);
        worker.pollAllActiveTenants();
        verifyNoInteractions(tenantRepository);

        outboxProperties.setWorkerEnabled(true);
        TenantEntity brokenTenant = tenant("broken_t");
        TenantEntity healthyTenant = tenant("acme");
        when(tenantRepository.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE))
                .thenReturn(List.of(brokenTenant, healthyTenant));
        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString()))
                .thenThrow(new IllegalStateException("DB timeout on broken_t"))
                .thenReturn(List.of());

        worker.pollAllActiveTenants();

        verify(outboxStore, times(2)).claimNextJobs(eq(20), eq(Duration.ofSeconds(60)), eq("worker-unit"));
        assertThat(TenantContext.getTenantId()).isEqualTo(TenantContext.DEFAULT_TENANT);
    }

    @Test
    void processTenantQueueShouldReconcileUserAndTriggerImmediateFollowUpWhenDirty() {
        UUID lease1 = UUID.randomUUID();
        UUID lease2 = UUID.randomUUID();
        KeycloakOutboxEventEntity job1 = reconcileEvent(10L, 501L, lease1);
        KeycloakOutboxEventEntity job2 = reconcileEvent(10L, 501L, lease2);

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(job1, false)))
                .thenReturn(List.of(new ClaimedOutboxJob(job2, false)))
                .thenReturn(List.of());

        UserEntity userV1 = activeLocalUser(501L, 1L, null);
        UserEntity userV2 = activeLocalUser(501L, 2L, "kc-sub-501");
        when(userRepository.findById(501L))
                .thenReturn(Optional.of(userV1))
                .thenReturn(Optional.of(userV2));

        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-sub-501", false));
        when(outboxStore.completeReconcileWithCas(
                10L, lease1, 501L, OutboxAggregateType.USER, 1L, "kc-sub-501", false, false))
                .thenReturn(new CasCompletionResult(true, true));
        when(outboxStore.completeReconcileWithCas(
                10L, lease2, 501L, OutboxAggregateType.USER, 2L, "kc-sub-501", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        int processed = worker.processTenantQueue("acme", 20);
        assertThat(processed).isEqualTo(2);
        assertThat(TenantContext.getTenantId()).isEqualTo(TenantContext.DEFAULT_TENANT);
        verify(keycloakUserSyncClient, times(2)).reconcileUser(eq("acme"), any(UserReconcilePayload.class));
    }

    @Test
    void processTenantQueueShouldMarkRetryOnKeycloakFailureAndHandleMissingUser() {
        UUID lease1 = UUID.randomUUID();
        UUID lease2 = UUID.randomUUID();
        KeycloakOutboxEventEntity kcFailJob = reconcileEvent(11L, 502L, lease1);
        KeycloakOutboxEventEntity missingUserJob = reconcileEvent(12L, 999L, lease2);

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(kcFailJob, false),
                        new ClaimedOutboxJob(missingUserJob, false)));

        when(userRepository.findById(502L)).thenReturn(Optional.of(activeLocalUser(502L, 1L, "kc-502")));
        when(userRepository.findById(999L)).thenReturn(Optional.empty());
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenThrow(new RuntimeException("Keycloak 504 timeout"));

        int processed = worker.processTenantQueue("acme", 20);
        assertThat(processed).isEqualTo(2);

        verify(outboxStore).markRetryOrFailedWithCas(
                11L, lease1, 502L, OutboxAggregateType.USER, OutboxJobType.RECONCILE_USER, "Keycloak 504 timeout");
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(12L), eq(lease2), eq(999L), eq(OutboxAggregateType.USER), eq(OutboxJobType.RECONCILE_USER), anyString());
    }

    @Test
    void processReconcileUserWhenFencedShouldRetryOrFailInsteadOfMarkingCompleted() {
        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity fencedJob = reconcileEvent(19L, 509L, lease);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(fencedJob, false)))
                .thenReturn(List.of());
        when(userRepository.findById(509L)).thenReturn(Optional.of(activeLocalUser(509L, 1L, "kc-509")));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-509", true));

        int processed = worker.processTenantQueue("acme", 20);
        assertThat(processed).isEqualTo(1);

        verify(outboxStore, never()).completeReconcileWithCas(
                anyLong(), any(), anyLong(), any(), anyLong(), any(), anyBoolean(), anyBoolean());
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(19L), eq(lease), eq(509L), eq(OutboxAggregateType.USER),
                eq(OutboxJobType.RECONCILE_USER), anyString());

        // When fenced because DB already moved ahead (syncVersion 2 > payload syncVersion 1), release cleanly to PENDING!
        UUID leaseAhead = UUID.randomUUID();
        KeycloakOutboxEventEntity aheadJob = reconcileEvent(20L, 510L, leaseAhead);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(aheadJob, false)))
                .thenReturn(List.of(new ClaimedOutboxJob(aheadJob, false)))
                .thenReturn(List.of());
        when(userRepository.findById(510L))
                .thenReturn(Optional.of(activeLocalUser(510L, 1L, "kc-510")))
                .thenReturn(Optional.of(activeLocalUser(510L, 2L, "kc-510")))
                .thenReturn(Optional.of(activeLocalUser(510L, 2L, "kc-510")));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-510", true))
                .thenReturn(new ReconcileResult("kc-510", false));
        when(outboxStore.releaseReconcileToPendingWithCas(20L, leaseAhead)).thenReturn(true);
        when(outboxStore.completeReconcileWithCas(
                20L, leaseAhead, 510L, OutboxAggregateType.USER, 2L, "kc-510", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(2);
        verify(outboxStore).releaseReconcileToPendingWithCas(20L, leaseAhead);
        verify(outboxStore, never()).markRetryOrFailedWithCas(
                eq(20L), any(), anyLong(), any(), any(), anyString());
    }

    @Test
    void processReconcileUserShouldCompleteWithoutKeycloakCallForUnboundPreStagedExternalUser() {
        UUID leaseNull = UUID.randomUUID();
        UUID leaseBlank = UUID.randomUUID();
        KeycloakOutboxEventEntity jobNull = reconcileEvent(35L, 710L, leaseNull);
        KeycloakOutboxEventEntity jobBlank = reconcileEvent(36L, 711L, leaseBlank);

        UserEntity extNull = activeLocalUser(710L, 1L, null);
        extNull.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        UserEntity extBlank = activeLocalUser(711L, 1L, "   ");
        extBlank.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        UserEntity extBound = activeLocalUser(712L, 2L, "kc-ext-712");
        extBound.setIdentitySource(IdentitySource.EXTERNAL_IDP);

        KeycloakOutboxEventEntity jobBound = reconcileEvent(37L, 712L, UUID.randomUUID());

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(jobNull, true),
                        new ClaimedOutboxJob(jobBlank, false),
                        new ClaimedOutboxJob(jobBound, false)))
                .thenReturn(List.of());
        when(userRepository.findById(710L)).thenReturn(Optional.of(extNull));
        when(userRepository.findById(711L)).thenReturn(Optional.of(extBlank));
        when(userRepository.findById(712L)).thenReturn(Optional.of(extBound));

        when(outboxStore.completeReconcileWithCas(
                35L, leaseNull, 710L, OutboxAggregateType.USER, 1L, null, true, false))
                .thenReturn(new CasCompletionResult(true, false));
        when(outboxStore.completeReconcileWithCas(
                36L, leaseBlank, 711L, OutboxAggregateType.USER, 1L, null, false, false))
                .thenReturn(new CasCompletionResult(true, true));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-ext-712", false));
        when(outboxStore.completeReconcileWithCas(
                37L, jobBound.getLeaseToken(), 712L, OutboxAggregateType.USER, 2L, "kc-ext-712", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(3);

        // Unbound EXTERNAL_IDP users must NEVER create unlinked KC accounts before Path B broker bind
        verify(keycloakUserSyncClient, times(1)).reconcileUser(eq("acme"), any(UserReconcilePayload.class));
        verify(outboxStore).completeReconcileWithCas(
                35L, leaseNull, 710L, OutboxAggregateType.USER, 1L, null, true, false);
        verify(outboxStore).completeReconcileWithCas(
                36L, leaseBlank, 711L, OutboxAggregateType.USER, 1L, null, false, false);

        UUID leaseLost = UUID.randomUUID();
        KeycloakOutboxEventEntity jobLost = reconcileEvent(38L, 710L, leaseLost);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(jobLost, false)));
        when(outboxStore.completeReconcileWithCas(
                38L, leaseLost, 710L, OutboxAggregateType.USER, 1L, null, false, false))
                .thenReturn(new CasCompletionResult(false, false));
        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(1);
    }

    @Test
    void processReconcileUserShouldNeverRecreateAnErasedUserInKeycloak() {
        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity job = reconcileEvent(45L, 810L, lease);
        UserEntity erased = activeLocalUser(810L, 4L, null);
        erased.setStatus(UserStatus.ERASED);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(job, false)))
                .thenReturn(List.of());
        when(userRepository.findById(810L)).thenReturn(Optional.of(erased));
        when(outboxStore.cancelJobWithCas(eq(45L), eq(lease), anyString())).thenReturn(true);

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(1);

        verify(keycloakUserSyncClient, never()).reconcileUser(anyString(), any(UserReconcilePayload.class));
        // cancelled, not completed: a completion would re-queue a job whose target version is ahead of the user
        verify(outboxStore).cancelJobWithCas(eq(45L), eq(lease), anyString());
        verify(outboxStore, never()).completeReconcileWithCas(
                anyLong(), any(), anyLong(), any(), anyLong(), any(), anyBoolean(), anyBoolean());
    }

    @Test
    void processActionEmailShouldDeferUntilKeycloakSubBoundCancelWhenIneligibleAndRespectDeliveryFlag() {
        UUID leaseWait = UUID.randomUUID();
        UUID leaseDisabled = UUID.randomUUID();
        UUID leaseExternal = UUID.randomUUID();
        UUID leaseReadyDisabledFlag = UUID.randomUUID();
        UUID leaseReadyEnabledFlag = UUID.randomUUID();

        KeycloakOutboxEventEntity waitJob = emailEvent(21L, 601L, leaseWait);
        KeycloakOutboxEventEntity disabledJob = emailEvent(22L, 602L, leaseDisabled);
        KeycloakOutboxEventEntity externalJob = emailEvent(23L, 603L, leaseExternal);
        KeycloakOutboxEventEntity readyPhase2Job = emailEvent(24L, 604L, leaseReadyDisabledFlag);
        KeycloakOutboxEventEntity readyPhase4Job = emailEvent(25L, 605L, leaseReadyEnabledFlag);

        when(userRepository.findById(601L)).thenReturn(Optional.of(activeLocalUser(601L, 1L, null)));
        UserEntity disabledUser = activeLocalUser(602L, 1L, "kc-602");
        disabledUser.setStatus(UserStatus.DISABLED);
        when(userRepository.findById(602L)).thenReturn(Optional.of(disabledUser));
        UserEntity externalUser = activeLocalUser(603L, 1L, "kc-603");
        externalUser.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        when(userRepository.findById(603L)).thenReturn(Optional.of(externalUser));
        when(userRepository.findById(604L)).thenReturn(Optional.of(syncedLocalUser(604L, 1L, "kc-604")));
        when(userRepository.findById(605L)).thenReturn(Optional.of(syncedLocalUser(605L, 1L, "kc-605")));

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(waitJob, false),
                        new ClaimedOutboxJob(disabledJob, false),
                        new ClaimedOutboxJob(externalJob, false),
                        new ClaimedOutboxJob(readyPhase2Job, false)));
        when(outboxStore.markActionEmailDispatchedWithCas(24L, leaseReadyDisabledFlag)).thenReturn(true);

        outboxProperties.setActionEmailDeliveryEnabled(false);
        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(4);

        verify(outboxStore).deferActionEmailWithCas(eq(21L), eq(leaseWait), any(Duration.class));
        verify(outboxStore).cancelActionEmailWithCas(eq(22L), eq(leaseDisabled), anyString());
        verify(outboxStore).cancelActionEmailWithCas(eq(23L), eq(leaseExternal), anyString());
        verify(outboxStore).markActionEmailDispatchedWithCas(24L, leaseReadyDisabledFlag);
        verify(keycloakUserSyncClient, never()).sendActionEmail(anyString(), anyString(), any(), anyInt());

        // When actionEmailDeliveryEnabled=true, pre-stamps DISPATCHED and records ambiguousDelivery on failure
        outboxProperties.setActionEmailDeliveryEnabled(true);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(readyPhase4Job, false)));
        when(outboxStore.markActionEmailDispatchedWithCas(25L, leaseReadyEnabledFlag)).thenReturn(true);
        doThrow(new RuntimeException("SMTP read timeout"))
                .when(keycloakUserSyncClient)
                .sendActionEmail("acme", "kc-605", List.of("UPDATE_PASSWORD"), 3600);

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(1);
        verify(outboxStore).markActionEmailAmbiguousFailure(25L, "SMTP read timeout");

        // RECONCILE_GROUP + action-email null/malformed payload + stale CAS + preserving caller TenantContext
        UUID leaseGroup = UUID.randomUUID();
        KeycloakOutboxEventEntity groupEvent = new KeycloakOutboxEventEntity();
        groupEvent.setId(26L);
        groupEvent.setJobType(OutboxJobType.RECONCILE_GROUP);
        groupEvent.setAggregateType(OutboxAggregateType.GROUP);
        groupEvent.setAggregateId(88L);
        groupEvent.setLeaseToken(leaseGroup);

        UUID leaseMalformedEmail = UUID.randomUUID();
        KeycloakOutboxEventEntity malformedEmail = emailEvent(27L, 606L, leaseMalformedEmail);
        malformedEmail.setPayload(null);

        UUID leaseStaleEmail = UUID.randomUUID();
        KeycloakOutboxEventEntity staleEmail = emailEvent(28L, 607L, leaseStaleEmail);
        staleEmail.setPayload(Map.of("actions", List.of("  "), "lifespanSeconds", -5));

        when(userRepository.findById(606L)).thenReturn(Optional.of(syncedLocalUser(606L, 1L, "kc-606")));
        when(userRepository.findById(607L)).thenReturn(Optional.of(syncedLocalUser(607L, 1L, "kc-607")));
        when(userRepository.findById(608L)).thenReturn(Optional.empty());
        when(userRepository.findById(609L)).thenReturn(Optional.of(activeLocalUser(609L, 1L, "   ")));

        UUID leaseMissingEmail = UUID.randomUUID();
        KeycloakOutboxEventEntity missingUserEmail = emailEvent(29L, 608L, leaseMissingEmail);
        UUID leaseBlankSubEmail = UUID.randomUUID();
        KeycloakOutboxEventEntity blankSubEmail = emailEvent(30L, 609L, leaseBlankSubEmail);
        UUID leaseBadActionsType = UUID.randomUUID();
        KeycloakOutboxEventEntity badActionsType = emailEvent(31L, 606L, leaseBadActionsType);
        badActionsType.setPayload(Map.of("actions", "not-a-list", "lifespanSeconds", "invalid"));
        UUID leaseMixedActions = UUID.randomUUID();
        KeycloakOutboxEventEntity mixedActions = emailEvent(32L, 606L, leaseMixedActions);
        mixedActions.setPayload(Map.of("actions", java.util.Arrays.asList(null, "VERIFY_EMAIL"), "lifespanSeconds", 900));

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(groupEvent, false),
                        new ClaimedOutboxJob(malformedEmail, false),
                        new ClaimedOutboxJob(staleEmail, false),
                        new ClaimedOutboxJob(missingUserEmail, false),
                        new ClaimedOutboxJob(blankSubEmail, false),
                        new ClaimedOutboxJob(badActionsType, false),
                        new ClaimedOutboxJob(mixedActions, false)));
        when(outboxStore.markActionEmailDispatchedWithCas(27L, leaseMalformedEmail)).thenReturn(true);
        when(outboxStore.markActionEmailDispatchedWithCas(28L, leaseStaleEmail)).thenReturn(false);
        when(outboxStore.markActionEmailDispatchedWithCas(31L, leaseBadActionsType)).thenReturn(true);
        when(outboxStore.markActionEmailDispatchedWithCas(32L, leaseMixedActions)).thenReturn(true);

        TenantContext.setTenantId("beta");
        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(7);
        assertThat(TenantContext.getTenantId()).isEqualTo("beta");
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(26L), eq(leaseGroup), eq(88L), eq(OutboxAggregateType.GROUP),
                eq(OutboxJobType.RECONCILE_GROUP), anyString());
        verify(outboxStore).cancelActionEmailWithCas(eq(29L), eq(leaseMissingEmail), anyString());
        verify(outboxStore).deferActionEmailWithCas(eq(30L), eq(leaseBlankSubEmail), any(Duration.class));
        verify(keycloakUserSyncClient, times(2))
                .sendActionEmail("acme", "kc-606", List.of("UPDATE_PASSWORD"), 3600);
        verify(keycloakUserSyncClient).sendActionEmail("acme", "kc-606", List.of("VERIFY_EMAIL"), 900);
        verify(keycloakUserSyncClient, never()).sendActionEmail(eq("acme"), eq("kc-607"), any(), anyInt());

        // MAX_FOLLOW_UP_PASSES cap + casUpdated == false branch
        UUID leaseCap = UUID.randomUUID();
        KeycloakOutboxEventEntity dirtyLoopEvent = reconcileEvent(33L, 606L, leaseCap);
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(dirtyLoopEvent, false)));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-606", false));
        when(outboxStore.completeReconcileWithCas(
                33L, leaseCap, 606L, OutboxAggregateType.USER, 1L, "kc-606", false, false))
                .thenReturn(new CasCompletionResult(true, true))
                .thenReturn(new CasCompletionResult(true, true))
                .thenReturn(new CasCompletionResult(true, true))
                .thenReturn(new CasCompletionResult(false, true));
        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(3);
        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(1);

        // PR-7: Bound SEND_ACTION_EMAIL deferral when SYNC_FAILED, expired createdOn, or PENDING_SYNC
        UUID leaseSyncFailed = UUID.randomUUID();
        KeycloakOutboxEventEntity syncFailedEmail = emailEvent(34L, 610L, leaseSyncFailed);
        UserEntity syncFailedUser = activeLocalUser(610L, 1L, null);
        syncFailedUser.setSyncStatus(SyncStatus.SYNC_FAILED);
        when(userRepository.findById(610L)).thenReturn(Optional.of(syncFailedUser));

        UUID leaseExpired = UUID.randomUUID();
        KeycloakOutboxEventEntity expiredEmail = emailEvent(35L, 611L, leaseExpired);
        expiredEmail.setCreatedOn(java.time.Instant.now().minusSeconds(7200));
        when(userRepository.findById(611L)).thenReturn(Optional.of(syncedLocalUser(611L, 1L, "kc-611")));

        UUID leasePendingSync = UUID.randomUUID();
        KeycloakOutboxEventEntity pendingSyncEmail = emailEvent(36L, 612L, leasePendingSync);
        pendingSyncEmail.setCreatedOn(java.time.Instant.now());
        when(userRepository.findById(612L)).thenReturn(Optional.of(activeLocalUser(612L, 2L, "kc-612")));

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(syncFailedEmail, false),
                        new ClaimedOutboxJob(expiredEmail, false),
                        new ClaimedOutboxJob(pendingSyncEmail, false)));

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(3);
        verify(outboxStore).cancelActionEmailWithCas(eq(34L), eq(leaseSyncFailed), anyString());
        verify(outboxStore).cancelActionEmailWithCas(eq(35L), eq(leaseExpired), anyString());
        verify(outboxStore).deferActionEmailWithCas(eq(36L), eq(leasePendingSync), any(Duration.class));
        verify(outboxStore, never()).markActionEmailDispatchedWithCas(eq(34L), any());
        verify(outboxStore, never()).markActionEmailDispatchedWithCas(eq(35L), any());
        verify(outboxStore, never()).markActionEmailDispatchedWithCas(eq(36L), any());
    }

    @Test
    void outboxServiceShouldHandleNonTxBoundedDispatchFailureIsolationAndShutdown() {
        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString()))
                .thenReturn(List.of(new ClaimedOutboxJob(reconcileEvent(40L, 501L, UUID.randomUUID()), false)))
                .thenReturn(List.of())
                .thenThrow(new IllegalStateException("Transient error"));
        when(userRepository.findById(501L)).thenReturn(Optional.empty());

        TenantContext.setTenantId("beta");
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(TenantContext.getTenantId()).isEqualTo("beta");

        // Exception inside bounded dispatch is caught and restores TenantContext
        outboxService.dispatchPendingBatch("acme", 1);
        assertThat(TenantContext.getTenantId()).isEqualTo("beta");

        // Multi-iteration loop + active TX without synchronization active
        TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString())).thenReturn(List.of());
        outboxService.dispatchPendingBatch("acme", 2);

        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString()))
                .thenReturn(List.of(new ClaimedOutboxJob(reconcileEvent(41L, 501L, UUID.randomUUID()), false)))
                .thenReturn(List.of(new ClaimedOutboxJob(reconcileEvent(42L, 501L, UUID.randomUUID()), false)));
        TransactionSynchronizationManager.setActualTransactionActive(false);
        outboxService.dispatchPendingBatch("acme", 2);

        OutboxService ownedExecutorService = new OutboxService(outboxStore, worker, outboxProperties);
        ownedExecutorService.shutdown();
        outboxService.shutdown();
    }

    @Test
    void outboxServiceShouldDeferDispatchUntilAfterCommitWhenTransactionActive() {
        outboxService.enqueueUserReconcile(701L, 1L);
        verify(outboxStore).upsertUserReconcile(701L, 1L);

        outboxService.enqueueActionEmail(701L, List.of("UPDATE_PASSWORD"), 3600);
        verify(outboxStore).enqueueActionEmail(701L, List.of("UPDATE_PASSWORD"), 3600);

        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString())).thenReturn(List.of());
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);

        outboxService.dispatchPendingBatch("acme", 2);
        // Must NOT claim or call Keycloak before TX commits!
        verify(outboxStore, never()).claimNextJobs(anyInt(), any(Duration.class), anyString());

        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) {
            sync.afterCommit();
        }
        verify(outboxStore).claimNextJobs(20, Duration.ofSeconds(60), "worker-unit");
        assertThat(TenantContext.getTenantId()).isEqualTo(TenantContext.DEFAULT_TENANT);
    }

    @Test
    void parallelPollLifecycleSuspendedTenantCheckAndLeaseDelegationShouldWorkCleanly() throws Exception {
        CoalescedOutboxWorker parallelWorker = new CoalescedOutboxWorker(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                tenantRepository,
                outboxProperties
        );
        assertThat(parallelWorker.isRunning()).isTrue();
        assertThat(parallelWorker.getPhase()).isEqualTo(Integer.MAX_VALUE - 100);

        CountDownLatch slowEntered = new CountDownLatch(1);
        CountDownLatch releaseSlow = new CountDownLatch(1);
        CountDownLatch fastRan = new CountDownLatch(1);
        AtomicInteger slowRuns = new AtomicInteger(0);
        when(tenantRepository.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE))
                .thenReturn(List.of(tenant("slow_t"), tenant("fast_t")));
        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString())).thenAnswer(inv -> {
            if ("slow_t".equals(TenantContext.getTenantId())) {
                slowRuns.incrementAndGet();
                slowEntered.countDown();
                releaseSlow.await(5, TimeUnit.SECONDS);
                return List.of();
            }
            fastRan.countDown();
            return List.of();
        });

        Thread pollThread = new Thread(parallelWorker::pollAllActiveTenants);
        pollThread.start();
        assertThat(slowEntered.await(5, TimeUnit.SECONDS)).isTrue();
        // Fast tenant completes immediately on sibling pool thread while slow_t blocks!
        assertThat(fastRan.await(5, TimeUnit.SECONDS)).isTrue();
        // Second poll while slow_t is still in flight skips duplicate slow_t
        parallelWorker.pollAllActiveTenants();
        releaseSlow.countDown();
        pollThread.join(5000);
        assertThat(slowRuns.get()).isEqualTo(1);

        // Lifecycle stop & start
        parallelWorker.stop();
        assertThat(parallelWorker.isRunning()).isFalse();
        parallelWorker.pollAllActiveTenants();
        parallelWorker.start();
        assertThat(parallelWorker.isRunning()).isTrue();

        // OutboxService tenant status guard + lease delegation
        org.mockito.Mockito.clearInvocations(outboxStore);
        TenantLookupService tenantLookup = mock(TenantLookupService.class);
        when(tenantLookup.findStatus("suspended_t")).thenReturn(Optional.of(TenantStatus.SUSPENDED));
        when(tenantLookup.findStatus("acme")).thenReturn(Optional.of(TenantStatus.ACTIVE));
        OutboxService guardedService = new OutboxService(
                outboxStore, worker, outboxProperties, tenantLookup, Runnable::run);

        guardedService.dispatchPendingBatch("suspended_t", 1);
        verify(outboxStore, never()).claimNextJobs(anyInt(), any(Duration.class), anyString());

        UUID lease = UUID.randomUUID();
        guardedService.claimUserReconcileLease(901L);
        verify(outboxStore).claimSpecificUserReconcileJob(901L, Duration.ofSeconds(60), "worker-unit");

        guardedService.completeUserRevocationSync(81L, lease, 901L, 3L, "kc-901", true);
        verify(outboxStore).completeReconcileWithCas(
                81L, lease, 901L, OutboxAggregateType.USER, 3L, "kc-901", true, false);

        guardedService.deferUserRevocationSync(81L, lease, 901L, "timeout", true);
        verify(outboxStore).markRetryOrFailedWithCas(
                81L, lease, 901L, OutboxAggregateType.USER, OutboxJobType.RECONCILE_USER, "timeout", true);

        guardedService.releaseUserReconcileToPending(81L, lease);
        verify(outboxStore).releaseReconcileToPendingWithCas(81L, lease);

        // afterCommit dedup (queued executor coalesces duplicate tenant dispatch) and rejected executor cleanup
        org.mockito.Mockito.clearInvocations(outboxStore);
        when(outboxStore.claimNextJobs(anyInt(), any(Duration.class), anyString())).thenReturn(List.of());
        List<Runnable> queuedRunnables = new java.util.ArrayList<>();
        OutboxService queuedService = new OutboxService(
                outboxStore, worker, outboxProperties, tenantLookup, queuedRunnables::add);
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
        queuedService.dispatchPendingBatch("acme", 1);
        queuedService.dispatchPendingBatch("acme", 1);
        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) {
            sync.afterCommit();
        }
        assertThat(queuedRunnables).hasSize(1);
        queuedRunnables.forEach(Runnable::run);
        verify(outboxStore, times(1)).claimNextJobs(20, Duration.ofSeconds(60), "worker-unit");
        TransactionSynchronizationManager.clearSynchronization();

        OutboxService rejectingService = new OutboxService(
                outboxStore, worker, outboxProperties, tenantLookup,
                cmd -> {
                    throw new java.util.concurrent.RejectedExecutionException("pool saturated");
                });
        TransactionSynchronizationManager.initSynchronization();
        rejectingService.dispatchPendingBatch("acme", 1);
        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) {
            sync.afterCommit();
        }
        TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);

        // R-2: dispatchPendingBatchAsync MUST offload to dispatchExecutor even when no TX is active, coalescing per-tenant
        org.mockito.Mockito.clearInvocations(outboxStore);
        List<Runnable> asyncTasks = new java.util.ArrayList<>();
        OutboxService asyncOutboxService = new OutboxService(
                outboxStore, worker, outboxProperties, tenantLookup, asyncTasks::add);
        assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
        asyncOutboxService.dispatchPendingBatchAsync("acme", 2);
        asyncOutboxService.dispatchPendingBatchAsync("acme", 2);
        verify(outboxStore, never()).claimNextJobs(anyInt(), any(Duration.class), anyString());
        assertThat(asyncTasks).hasSize(1);
        asyncTasks.getFirst().run();
        verify(outboxStore, times(1)).claimNextJobs(20, Duration.ofSeconds(60), "worker-unit");

        // Rejected async execution removes tenant from coalescing set cleanly
        OutboxService rejectingAsyncService = new OutboxService(
                outboxStore, worker, outboxProperties, tenantLookup,
                cmd -> {
                    throw new java.util.concurrent.RejectedExecutionException("pool saturated");
                });
        rejectingAsyncService.dispatchPendingBatchAsync("acme", 1);

        // dispatchPendingBatchAsync inside active transaction registers afterCommit synchronization
        asyncTasks.clear();
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
        asyncOutboxService.dispatchPendingBatchAsync("acme", 1);
        assertThat(asyncTasks).isEmpty();
        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) {
            sync.afterCommit();
        }
        TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
        assertThat(asyncTasks).hasSize(1);
        asyncTasks.getFirst().run();

        // Synchronous dispatchPendingBatch awaits an active background async dispatch before claiming
        java.util.concurrent.CountDownLatch inFlightStarted = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch allowFinish = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.ExecutorService realPool = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            OutboxStore gatedStore = mock(OutboxStore.class);
            when(gatedStore.claimNextJobs(anyInt(), any(Duration.class), anyString())).thenAnswer(inv -> {
                inFlightStarted.countDown();
                allowFinish.await(5, TimeUnit.SECONDS);
                return List.of();
            });
            OutboxService gatedService = new OutboxService(
                    gatedStore,
                    new CoalescedOutboxWorker(
                            gatedStore, userRepository, keycloakUserSyncClient,
                            tenantRepository, outboxProperties, (Executor) Runnable::run),
                    outboxProperties,
                    tenantLookup,
                    realPool);
            gatedService.dispatchPendingBatchAsync("acme", 1);
            assertThat(inFlightStarted.await(5, TimeUnit.SECONDS)).isTrue();
            allowFinish.countDown();
            gatedService.dispatchPendingBatch("acme", 1);
            verify(gatedStore, times(2)).claimNextJobs(20, Duration.ofSeconds(60), "worker-unit");

            // Interrupted while waiting on in-flight dispatch preserves interrupt flag cleanly
            java.util.concurrent.CountDownLatch interruptWaitGate = new java.util.concurrent.CountDownLatch(1);
            OutboxService hungService = new OutboxService(
                    gatedStore, worker, outboxProperties, tenantLookup,
                    cmd -> {
                        // Intentionally keep future uncompleted in asyncTasks while thread interrupts itself
                        asyncTasks.add(cmd);
                        interruptWaitGate.countDown();
                    });
            asyncTasks.clear();
            hungService.dispatchPendingBatchAsync("acme", 1);
            assertThat(interruptWaitGate.await(5, TimeUnit.SECONDS)).isTrue();
            hungService.awaitInFlightDispatches("acme", 15L);
            Thread.currentThread().interrupt();
            hungService.dispatchPendingBatch("acme", 1);
            assertThat(Thread.interrupted()).isTrue();
            asyncTasks.forEach(Runnable::run);
        } finally {
            realPool.shutdownNow();
        }
    }

    @Test
    void processReconcileGroupShouldHandleHappyDirtyMissingFencedAheadAndFailures() {
        GroupRepository groupRepository = mock(GroupRepository.class);
        KeycloakGroupSyncClient groupSyncClient = mock(KeycloakGroupSyncClient.class);
        CoalescedOutboxWorker groupWorker = new CoalescedOutboxWorker(
                outboxStore,
                userRepository,
                keycloakUserSyncClient,
                groupRepository,
                groupSyncClient,
                tenantRepository,
                outboxProperties,
                (Executor) Runnable::run
        );

        UUID lease1 = UUID.randomUUID();
        UUID lease2 = UUID.randomUUID();
        KeycloakOutboxEventEntity job1 = groupReconcileEvent(101L, 801L, lease1, 1L);
        KeycloakOutboxEventEntity job2 = groupReconcileEvent(101L, 801L, lease2, 2L);
        GroupEntity grpV1 = activeGroup(801L, 1L, null);
        GroupEntity grpV2 = activeGroup(801L, 2L, "kc-grp-801");

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(job1, false)))
                .thenReturn(List.of(new ClaimedOutboxJob(job2, false)))
                .thenReturn(List.of());
        when(groupRepository.findById(801L))
                .thenReturn(Optional.of(grpV1))
                .thenReturn(Optional.of(grpV2));
        when(groupSyncClient.reconcileGroup(eq("acme"), any(GroupReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-grp-801", false));
        when(outboxStore.completeReconcileWithCas(
                101L, lease1, 801L, OutboxAggregateType.GROUP, 1L, "kc-grp-801", false, false))
                .thenReturn(new CasCompletionResult(true, true));
        when(outboxStore.completeReconcileWithCas(
                101L, lease2, 801L, OutboxAggregateType.GROUP, 2L, "kc-grp-801", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        assertThat(groupWorker.processTenantQueue("acme", 20)).isEqualTo(2);

        // Missing group, exception, fenced-unchanged, and fenced-ahead release
        UUID leaseMissing = UUID.randomUUID();
        UUID leaseErr = UUID.randomUUID();
        UUID leaseFenced = UUID.randomUUID();
        UUID leaseAhead = UUID.randomUUID();
        KeycloakOutboxEventEntity missingJob = groupReconcileEvent(102L, 802L, leaseMissing, 1L);
        KeycloakOutboxEventEntity errJob = groupReconcileEvent(103L, 803L, leaseErr, 1L);
        KeycloakOutboxEventEntity fencedJob = groupReconcileEvent(104L, 804L, leaseFenced, 1L);
        KeycloakOutboxEventEntity aheadJob = groupReconcileEvent(105L, 805L, leaseAhead, 2L);

        when(groupRepository.findById(802L)).thenReturn(Optional.empty());
        when(groupRepository.findById(803L)).thenReturn(Optional.of(activeGroup(803L, 1L, "kc-803")));
        when(groupRepository.findById(804L)).thenReturn(Optional.of(activeGroup(804L, 1L, "kc-804")));
        when(groupRepository.findById(805L))
                .thenReturn(Optional.of(activeGroup(805L, 1L, "kc-805")))
                .thenReturn(Optional.of(activeGroup(805L, 2L, "kc-805")));
        when(groupSyncClient.reconcileGroup(eq("acme"), any(GroupReconcilePayload.class)))
                .thenThrow(new RuntimeException("KC 502"))
                .thenReturn(new ReconcileResult("kc-804", true))
                .thenReturn(new ReconcileResult("kc-805", true));
        when(outboxStore.releaseReconcileToPendingWithCas(105L, leaseAhead)).thenReturn(true);

        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(missingJob, false),
                        new ClaimedOutboxJob(errJob, false),
                        new ClaimedOutboxJob(fencedJob, false),
                        new ClaimedOutboxJob(aheadJob, false)))
                .thenReturn(List.of());

        assertThat(groupWorker.processTenantQueue("acme", 20)).isEqualTo(4);
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(102L), eq(leaseMissing), eq(802L), eq(OutboxAggregateType.GROUP),
                eq(OutboxJobType.RECONCILE_GROUP), anyString());
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(103L), eq(leaseErr), eq(803L), eq(OutboxAggregateType.GROUP),
                eq(OutboxJobType.RECONCILE_GROUP), eq("KC 502"));
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(104L), eq(leaseFenced), eq(804L), eq(OutboxAggregateType.GROUP),
                eq(OutboxJobType.RECONCILE_GROUP), anyString());
        verify(outboxStore).releaseReconcileToPendingWithCas(105L, leaseAhead);

        // Additional RECONCILE_GROUP branches: missing keycloakGroupSyncClient, fenced dirty/targetVersion, casUpdated=false
        CoalescedOutboxWorker noClientWorker = new CoalescedOutboxWorker(
                outboxStore, userRepository, keycloakUserSyncClient,
                groupRepository, null, tenantRepository, outboxProperties, (Executor) Runnable::run);
        UUID leaseNoClient = UUID.randomUUID();
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(new ClaimedOutboxJob(groupReconcileEvent(106L, 806L, leaseNoClient, 1L), false)))
                .thenReturn(List.of());
        assertThat(noClientWorker.processTenantQueue("acme", 20)).isEqualTo(1);
        verify(outboxStore).markRetryOrFailedWithCas(
                eq(106L), eq(leaseNoClient), eq(806L), eq(OutboxAggregateType.GROUP),
                eq(OutboxJobType.RECONCILE_GROUP), anyString());

        UUID leaseDirtyFenced = UUID.randomUUID();
        KeycloakOutboxEventEntity dirtyFencedJob = groupReconcileEvent(107L, 807L, leaseDirtyFenced, 1L);
        dirtyFencedJob.setDirty(true);
        UUID leaseTargetAheadFenced = UUID.randomUUID();
        KeycloakOutboxEventEntity targetAheadFencedJob = groupReconcileEvent(108L, 808L, leaseTargetAheadFenced, 5L);
        UUID leaseCasLost = UUID.randomUUID();
        KeycloakOutboxEventEntity casLostJob = groupReconcileEvent(109L, 809L, leaseCasLost, 1L);

        when(groupRepository.findById(807L)).thenReturn(Optional.of(activeGroup(807L, 1L, "kc-807")));
        when(groupRepository.findById(808L)).thenReturn(Optional.of(activeGroup(808L, 1L, "kc-808")));
        when(groupRepository.findById(809L)).thenReturn(Optional.of(activeGroup(809L, 1L, "kc-809")));
        org.mockito.Mockito.reset(groupSyncClient);
        when(groupSyncClient.reconcileGroup(eq("acme"), any(GroupReconcilePayload.class)))
                .thenReturn(new ReconcileResult("kc-807", true))
                .thenReturn(new ReconcileResult("kc-808", true))
                .thenReturn(new ReconcileResult("kc-809", false));
        when(outboxStore.releaseReconcileToPendingWithCas(107L, leaseDirtyFenced)).thenReturn(false);
        when(outboxStore.releaseReconcileToPendingWithCas(108L, leaseTargetAheadFenced)).thenReturn(false);
        when(outboxStore.completeReconcileWithCas(
                109L, leaseCasLost, 809L, OutboxAggregateType.GROUP, 1L, "kc-809", false, false))
                .thenReturn(new CasCompletionResult(false, true));
        when(outboxStore.claimNextJobs(20, Duration.ofSeconds(60), "worker-unit"))
                .thenReturn(List.of(
                        new ClaimedOutboxJob(dirtyFencedJob, false),
                        new ClaimedOutboxJob(targetAheadFencedJob, false),
                        new ClaimedOutboxJob(casLostJob, false)))
                .thenReturn(List.of());
        assertThat(groupWorker.processTenantQueue("acme", 20)).isEqualTo(3);
    }

    private static KeycloakOutboxEventEntity groupReconcileEvent(
            long id, long groupId, UUID leaseToken, long targetVersion) {
        KeycloakOutboxEventEntity event = new KeycloakOutboxEventEntity();
        event.setId(id);
        event.setJobType(OutboxJobType.RECONCILE_GROUP);
        event.setAggregateType(OutboxAggregateType.GROUP);
        event.setAggregateId(groupId);
        event.setTargetVersion(targetVersion);
        event.setStatus(OutboxStatus.IN_PROGRESS);
        event.setLeaseToken(leaseToken);
        return event;
    }

    private static GroupEntity activeGroup(long id, long syncVersion, String groupId) {
        GroupEntity group = new GroupEntity();
        group.setId(id);
        group.setName("Group-" + id);
        group.setGroupId(groupId);
        group.setStatus(GroupStatus.ACTIVE);
        group.setSyncVersion(syncVersion);
        group.setSyncedVersion(0L);
        group.setSyncStatus(SyncStatus.PENDING_SYNC);
        return group;
    }

    private static TenantEntity tenant(String tenantId) {
        TenantEntity entity = new TenantEntity();
        entity.setTenantId(tenantId);
        entity.setStatus(TenantStatus.ACTIVE);
        return entity;
    }

    private static KeycloakOutboxEventEntity reconcileEvent(long id, long userId, UUID leaseToken) {
        KeycloakOutboxEventEntity event = new KeycloakOutboxEventEntity();
        event.setId(id);
        event.setJobType(OutboxJobType.RECONCILE_USER);
        event.setAggregateType(OutboxAggregateType.USER);
        event.setAggregateId(userId);
        event.setTargetVersion(1L);
        event.setStatus(OutboxStatus.IN_PROGRESS);
        event.setLeaseToken(leaseToken);
        return event;
    }

    private static KeycloakOutboxEventEntity emailEvent(long id, long userId, UUID leaseToken) {
        KeycloakOutboxEventEntity event = new KeycloakOutboxEventEntity();
        event.setId(id);
        event.setJobType(OutboxJobType.SEND_ACTION_EMAIL);
        event.setAggregateType(OutboxAggregateType.USER);
        event.setAggregateId(userId);
        event.setStatus(OutboxStatus.IN_PROGRESS);
        event.setLeaseToken(leaseToken);
        event.setPayload(Map.of("actions", List.of("UPDATE_PASSWORD"), "lifespanSeconds", 3600));
        return event;
    }

    private static UserEntity activeLocalUser(long id, long syncVersion, String keycloakSub) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setKeycloakSub(keycloakSub);
        user.setUserName("user_" + id);
        user.setEmailId("user_" + id + "@" + "acme.invalid");
        user.setFirstName("First");
        user.setLastName("Last");
        user.setLocale("en");
        user.setStatus(UserStatus.ACTIVE);
        user.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        user.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        user.setSyncVersion(syncVersion);
        user.setSyncedVersion(0L);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        return user;
    }

    private static UserEntity syncedLocalUser(long id, long syncVersion, String keycloakSub) {
        UserEntity user = activeLocalUser(id, syncVersion, keycloakSub);
        user.setSyncedVersion(syncVersion);
        user.setSyncStatus(SyncStatus.SYNCED);
        return user;
    }
}
