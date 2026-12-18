package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.tenant.TenantEntity;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class UserErasureWorkerTest {

    private static final Instant NOW = Instant.parse("2026-02-01T00:00:00Z");

    private UserErasureRequestRepository requests;
    private UserErasurePersistenceService persistence;
    private KeycloakUserSyncClient keycloak;
    private TenantRepository tenants;
    private UserErasureWorker worker;

    @BeforeEach
    void setUp() {
        TenantContext.clear();
        requests = mock(UserErasureRequestRepository.class);
        persistence = mock(UserErasurePersistenceService.class);
        keycloak = mock(KeycloakUserSyncClient.class);
        tenants = mock(TenantRepository.class);
        worker = new UserErasureWorker(requests, persistence, keycloak, tenants, true,
                Clock.fixed(NOW, ZoneOffset.UTC));
        worker.onReady();
    }

    @Test
    void dueRequestIsAnonymisedFirstThenTheKeycloakUserIsDeleted() {
        when(requests.findDue(eq(UserErasureStatus.SCHEDULED), eq(NOW), any())).thenReturn(List.of(request(1L, null)));
        when(requests.findByStatusOrderByAnonymisedAtAsc(eq(UserErasureStatus.ANONYMISED), any()))
                .thenReturn(List.of(request(1L, "sub-1")));

        worker.processTenant("acme");

        InOrder order = inOrder(persistence, keycloak);
        order.verify(persistence).anonymiseTx(1L);
        order.verify(keycloak).deleteUser("acme", "sub-1");
        order.verify(persistence).completeTx(1L);
        assertThat(TenantContext.getTenantId()).isEqualTo("public"); // tenant context restored
    }

    @Test
    void keycloakFailureLeavesTheRequestOpenForTheNextPoll() {
        when(requests.findDue(any(), any(), any())).thenReturn(List.of());
        when(requests.findByStatusOrderByAnonymisedAtAsc(eq(UserErasureStatus.ANONYMISED), any()))
                .thenReturn(List.of(request(2L, "sub-2")));
        doThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "down"))
                .when(keycloak).deleteUser("acme", "sub-2");

        worker.processTenant("acme");

        verify(persistence, never()).completeTx(anyLong());
        verify(persistence).recordFailureTx(eq(2L), anyString());
    }

    @Test
    void anonymiseFailureIsRecordedAndOtherRequestsStillRun() {
        when(requests.findDue(any(), any(), any())).thenReturn(List.of(request(3L, null), request(4L, null)));
        when(requests.findByStatusOrderByAnonymisedAtAsc(any(), any())).thenReturn(List.of());
        doThrow(new IllegalStateException("db down")).when(persistence).anonymiseTx(3L);

        worker.processTenant("acme");

        verify(persistence).recordFailureTx(eq(3L), anyString());
        verify(persistence).anonymiseTx(4L);
    }

    @Test
    void aFailureWhileRecordingTheFailureDoesNotStopTheWorker() {
        when(requests.findDue(any(), any(), any())).thenReturn(List.of(request(5L, null)));
        when(requests.findByStatusOrderByAnonymisedAtAsc(any(), any())).thenReturn(List.of());
        doThrow(new IllegalStateException("db down")).when(persistence).anonymiseTx(5L);
        doThrow(new IllegalStateException("still down")).when(persistence).recordFailureTx(eq(5L), any());

        worker.processTenant("acme");

        verify(persistence).recordFailureTx(eq(5L), any());
    }

    @Test
    void pollVisitsEveryActiveTenantAndSurvivesATenantFailure() {
        TenantEntity a = mock(TenantEntity.class);
        TenantEntity b = mock(TenantEntity.class);
        when(a.getTenantId()).thenReturn("acme");
        when(b.getTenantId()).thenReturn("globex");
        when(tenants.findByStatusOrderByTenantIdAsc(TenantStatus.ACTIVE)).thenReturn(List.of(a, b));
        when(requests.findDue(any(), any(), any())).thenThrow(new IllegalStateException("no schema"))
                .thenReturn(List.of());
        when(requests.findByStatusOrderByAnonymisedAtAsc(any(), any())).thenReturn(List.of());

        worker.poll();

        verify(requests, org.mockito.Mockito.times(2)).findDue(any(), any(), any());
    }

    @Test
    void pollDoesNothingWhenDisabledOrNotReady() {
        UserErasureWorker disabled = new UserErasureWorker(requests, persistence, keycloak, tenants, false,
                Clock.fixed(NOW, ZoneOffset.UTC));
        disabled.onReady();
        disabled.poll();
        UserErasureWorker notReady = new UserErasureWorker(requests, persistence, keycloak, tenants, true,
                Clock.fixed(NOW, ZoneOffset.UTC));
        notReady.poll();

        verifyNoInteractions(tenants);
    }

    private static UserErasureRequestEntity request(Long id, String sub) {
        UserErasureRequestEntity request = new UserErasureRequestEntity();
        request.setId(id);
        request.setUserId(id + 1000);
        request.setKeycloakSub(sub);
        return request;
    }
}
