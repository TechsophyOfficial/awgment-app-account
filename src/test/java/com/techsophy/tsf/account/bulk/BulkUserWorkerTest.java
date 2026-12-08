package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.CreateUserRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BulkUserWorkerTest {

    private final BulkBatchRepository batches = mock(BulkBatchRepository.class);
    private final BulkRowWriter writer = mock(BulkRowWriter.class);
    private final BulkRowValidator validator = mock(BulkRowValidator.class);
    private final UserRepository users = mock(UserRepository.class);
    private final KeycloakUserSyncClient keycloak = mock(KeycloakUserSyncClient.class);
    private final OutboxService outbox = mock(OutboxService.class);
    private final BulkUserWorker worker = new BulkUserWorker(
            batches, writer, validator, users, keycloak, outbox, mock(TenantRepository.class), true);

    private final CreateUserRequest request = new CreateUserRequest("a", "a@x.io", null, null, null, null,
            null, null, null, IdentitySource.KEYCLOAK_LOCAL, null, List.of(), List.of());

    @BeforeEach
    void operatorMayCreateUsers() {
        BulkBatchEntity batch = new BulkBatchEntity();
        batch.setDocumentId(7L);
        batch.setOperatorId(1L);
        when(batches.findByStatusInOrderByCreatedAtAsc(any())).thenReturn(List.of(batch));
        UserEntity operator = new UserEntity();
        operator.setStatus(UserStatus.ACTIVE);
        operator.setKeycloakSub("op");
        when(users.findById(1L)).thenReturn(Optional.of(operator));
        when(keycloak.fetchEnabledUserClientRoles("acme", "op")).thenReturn(Set.of("awgment-account-all"));
        when(validator.validate(any(), any())).thenReturn(List.of(new BulkRowValidator.Result(1, request, null)));
    }

    private BulkUserEntity claimedRow(int attempts) {
        BulkUserEntity row = new BulkUserEntity();
        row.setId(10L);
        row.setRowNumber(1);
        row.setProvisioningKey("bulk:7:1");
        row.setUserData(new LinkedHashMap<>(Map.of("userName", "a")));
        row.setAttemptCount(attempts);
        row.setLeaseToken(UUID.randomUUID());
        when(writer.claim(7L)).thenReturn(List.of(row));
        return row;
    }

    @Test
    void aRowWhoseUserExistsIsCompletedWithoutBeingValidatedAgain() {
        BulkUserEntity row = claimedRow(2);
        UserEntity created = new UserEntity();
        created.setId(99L);
        created.setProvisioningKey("bulk:7:1");
        when(users.findByProvisioningKeyIn(List.of("bulk:7:1"))).thenReturn(List.of(created));

        worker.processTenant("acme");

        verify(writer).complete(row, 99L);
        verify(validator, never()).validate(any(), any());
    }

    @Test
    void aKeycloakOutageCostsTheRowNoAttempt() {
        BulkUserEntity row = claimedRow(BulkUserWorker.MAX_ATTEMPTS);
        when(keycloak.accountExists(anyString(), anyString(), anyString()))
                .thenThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "down"));

        worker.processTenant("acme");

        verify(writer).release(row, false);
        verify(writer, never()).fail(any(), anyString());
    }

    @Test
    void aRowThatKeepsFailingIsGivenUp() {
        BulkUserEntity row = claimedRow(BulkUserWorker.MAX_ATTEMPTS);
        when(validator.validate(any(), any())).thenThrow(new IllegalStateException("poison"));

        worker.processTenant("acme");

        verify(writer).fail(row, "Could not be processed after 5 attempts.");
    }

    @Test
    void aFailedImportHandsTheUserToTheOrdinarySync() {
        BulkUserEntity row = claimedRow(1);
        UserEntity user = new UserEntity();
        user.setId(99L);
        user.setUserName("a");
        user.setEmailId("a@x.io");
        user.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        user.setStatus(UserStatus.ACTIVE);
        user.setSyncVersion(1L);
        KeycloakOutboxEventEntity event = mock(KeycloakOutboxEventEntity.class);
        when(event.getId()).thenReturn(5L);
        ClaimedOutboxJob job = mock(ClaimedOutboxJob.class);
        when(job.event()).thenReturn(event);
        when(writer.provision(row, request, "op")).thenReturn(new BulkRowWriter.Provisioned(user, job));
        when(keycloak.importUsers(anyString(), any()))
                .thenThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "409"));

        worker.processTenant("acme");

        verify(outbox).releaseUserReconcileToPending(5L, null);
    }
}
