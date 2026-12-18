package com.techsophy.tsf.account.outbox;

import com.techsophy.tsf.account.tenant.TenantLookupService;
import com.techsophy.tsf.account.tenant.TenantStatus;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OutboxServiceTest {

    @Test
    void defaultDispatchExecutorShouldUseAbortPolicyAndCleanUpStateOnQueueSaturation() throws Exception {
        OutboxStore outboxStore = mock(OutboxStore.class);
        CoalescedOutboxWorker worker = mock(CoalescedOutboxWorker.class);
        OutboxProperties props = new OutboxProperties();
        props.setBatchSize(10);
        TenantLookupService tenantLookup = mock(TenantLookupService.class);
        when(tenantLookup.findStatus(anyString())).thenReturn(Optional.of(TenantStatus.ACTIVE));

        CountDownLatch workerEntered = new CountDownLatch(4);
        CountDownLatch releaseWorkers = new CountDownLatch(1);
        when(worker.processTenantQueue(anyString(), anyInt())).thenAnswer(inv -> {
            workerEntered.countDown();
            releaseWorkers.await(10, TimeUnit.SECONDS);
            return 0;
        });

        OutboxService service = new OutboxService(outboxStore, worker, props);
        try {
            Field execField = OutboxService.class.getDeclaredField("dispatchExecutor");
            execField.setAccessible(true);
            ThreadPoolExecutor executor = (ThreadPoolExecutor) execField.get(service);
            assertThat(executor.getRejectedExecutionHandler())
                    .isInstanceOf(ThreadPoolExecutor.AbortPolicy.class);

            // Saturate all 4 worker threads + 128 queue slots + overflow (133+ distinct valid tenants)
            for (int i = 1; i <= 4; i++) {
                service.dispatchPendingBatchAsync("t_busy_" + i, 1);
            }
            assertThat(workerEntered.await(5, TimeUnit.SECONDS)).isTrue();

            for (int i = 1; i <= 140; i++) {
                service.dispatchPendingBatchAsync("t_queue_" + i, 1);
            }

            // Overflowed tenants must have been removed from queuedDispatchTenants & inFlightDispatches
            Field queuedField = OutboxService.class.getDeclaredField("queuedDispatchTenants");
            queuedField.setAccessible(true);
            @SuppressWarnings("unchecked")
            var queuedTenants = (java.util.Set<String>) queuedField.get(service);

            Field inFlightField = OutboxService.class.getDeclaredField("inFlightDispatches");
            inFlightField.setAccessible(true);
            @SuppressWarnings("unchecked")
            var inFlight = (java.util.concurrent.ConcurrentHashMap<String, ?>) inFlightField.get(service);

            // At least the 12 overflowed tenants were rejected and cleaned up
            assertThat(queuedTenants.size()).isLessThanOrEqualTo(128);
            assertThat(inFlight.size()).isLessThanOrEqualTo(132);
            assertThat(inFlight).doesNotContainKey("t_queue_140");
            assertThat(queuedTenants).doesNotContain("t_queue_140");
        } finally {
            releaseWorkers.countDown();
            service.shutdown();
        }
    }

    @Test
    void cancelJobWithCasShouldDelegateToTheStoreWithTheLeaseToken() {
        OutboxStore outboxStore = mock(OutboxStore.class);
        OutboxService service = new OutboxService(
                outboxStore, mock(CoalescedOutboxWorker.class), new OutboxProperties());
        java.util.UUID lease = java.util.UUID.randomUUID();
        when(outboxStore.cancelJobWithCas(5L, lease, "why")).thenReturn(true);

        org.assertj.core.api.Assertions.assertThat(service.cancelJobWithCas(5L, lease, "why")).isTrue();
        org.mockito.Mockito.verify(outboxStore).cancelJobWithCas(5L, lease, "why");
        service.shutdown();
    }

    @Test
    void abortedEnqueueShouldAllowSubsequentRetryOncePoolDrains() throws Exception {
        OutboxStore outboxStore = mock(OutboxStore.class);
        CoalescedOutboxWorker worker = mock(CoalescedOutboxWorker.class);
        OutboxProperties props = new OutboxProperties();
        props.setBatchSize(5);
        when(worker.processTenantQueue(anyString(), anyInt())).thenReturn(0);

        OutboxService service = new OutboxService(
                outboxStore,
                worker,
                props,
                cmd -> {
                    throw new java.util.concurrent.RejectedExecutionException("saturated");
                }
        );

        service.dispatchPendingBatchAsync("acme", 1);

        // Because AbortPolicy cleanup cleared queuedDispatchTenants + inFlightDispatches, a retry proceeds
        Field queuedField = OutboxService.class.getDeclaredField("queuedDispatchTenants");
        queuedField.setAccessible(true);
        @SuppressWarnings("unchecked")
        var queuedTenants = (java.util.Set<String>) queuedField.get(service);
        assertThat(queuedTenants).doesNotContain("acme");

        service.awaitInFlightDispatches("acme", Duration.ofSeconds(1).toMillis());
    }

    @Test
    void shouldDelegateEnqueueCasHelpersAndShutdownCleanly() {
        OutboxStore outboxStore = mock(OutboxStore.class);
        CoalescedOutboxWorker worker = mock(CoalescedOutboxWorker.class);
        OutboxProperties props = new OutboxProperties();
        java.util.UUID lease = java.util.UUID.randomUUID();

        OutboxService ownedService = new OutboxService(
                outboxStore, worker, props,
                (org.springframework.beans.factory.ObjectProvider<TenantLookupService>) null);
        ownedService.enqueueUserReconcile(10L, 2L);
        ownedService.enqueueActionEmail(10L, List.of("UPDATE_PASSWORD"), 3600);
        ownedService.completeUserRevocationSync(1L, lease, 10L, 2L, "kc-10", false);
        ownedService.completeUserReconcileWithCas(1L, lease, 10L, 2L, "kc-10", true, true);
        ownedService.markUserReconcileRetryWithCas(1L, lease, 10L, "err", true);

        org.mockito.Mockito.verify(outboxStore).upsertUserReconcile(10L, 2L);
        org.mockito.Mockito.verify(outboxStore).enqueueActionEmail(10L, List.of("UPDATE_PASSWORD"), 3600);
        org.mockito.Mockito.verify(outboxStore).completeReconcileWithCas(
                1L, lease, 10L, OutboxAggregateType.USER, 2L, "kc-10", true, true);
        org.mockito.Mockito.verify(outboxStore).markRetryOrFailedWithCas(
                1L, lease, 10L, OutboxAggregateType.USER, OutboxJobType.RECONCILE_USER, "err", true);

        // PR-8: dispatchPendingBatchAsyncSafely handles null service, null/blank/public tenant, and exceptions
        OutboxService.dispatchPendingBatchAsyncSafely(null, "acme", 1);
        OutboxService.dispatchPendingBatchAsyncSafely(ownedService, null, 1);
        OutboxService.dispatchPendingBatchAsyncSafely(ownedService, "  ", 1);
        OutboxService.dispatchPendingBatchAsyncSafely(ownedService, "public", 1);

        OutboxService throwingAsync = new OutboxService(
                outboxStore, worker, props,
                cmd -> {
                    throw new RuntimeException("dispatch pool error");
                });
        throwingAsync.dispatchPendingBatchAsyncSafely("acme", 1);

        ownedService.shutdown();
    }
}
