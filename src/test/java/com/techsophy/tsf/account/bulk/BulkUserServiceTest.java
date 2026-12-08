package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.bulk.dto.BulkBatchStatusResponse;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BulkUserServiceTest {

    private final BulkBatchRepository batches = mock(BulkBatchRepository.class);
    private final BulkUserRepository rows = mock(BulkUserRepository.class);
    private final SecurityAuditService audit = mock(SecurityAuditService.class);
    private final BulkUserService service = new BulkUserService(batches, rows, audit, mock(BulkRowWriter.class));
    private final BulkUserController controller = new BulkUserController(service, null, null, null);

    @Test
    void deletesOnlyRowsThatAreNotProcessingOrDone() {
        CallerPrincipal caller = new CallerPrincipal("sub", "acme", Set.of(), false);
        when(rows.deleteIfStatusIn(eq(1L), any())).thenReturn(1);
        service.deleteRow(1L, caller);

        when(rows.existsById(2L)).thenReturn(true);
        assertThatThrownBy(() -> service.deleteRow(2L, caller)).hasMessageContaining("cannot be deleted");
        assertThatThrownBy(() -> service.deleteRow(3L, caller)).hasMessageContaining("not found");
    }

    @Test
    void statusCombinesCountsAndFailureReasons() {
        givenBatch();
        when(rows.countByStatus(7L)).thenReturn(List.of(
                new Object[]{BulkRowStatus.COMPLETED, 3L}, new Object[]{BulkRowStatus.FAILED, 1L}));
        when(rows.findTop100ByDocumentIdAndStatusOrderByRowNumberAsc(7L, BulkRowStatus.FAILED))
                .thenReturn(List.of(failedRow()));

        BulkBatchStatusResponse status = controller.status(7L).getBody();

        assertThat(status.completed()).isEqualTo(3);
        assertThat(status.failed()).isEqualTo(1);
        assertThat(status.created()).isZero();
        assertThat(status.failures()).singleElement().satisfies(f -> {
            assertThat(f.userName()).isEqualTo("dup");
            assertThat(f.reason()).isEqualTo("Email already exists.");
        });
    }

    @Test
    void listsRowsWithAndWithoutStatusFilter() {
        givenBatch();
        when(rows.findByDocumentId(eq(7L), any(Pageable.class))).thenReturn(new PageImpl<>(List.of(failedRow())));
        when(rows.findByDocumentIdAndStatus(eq(7L), eq(BulkRowStatus.COMPLETED), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));

        assertThat(controller.list(7L, null, 0, 20).getBody().content()).hasSize(1);
        assertThat(controller.list(7L, BulkRowStatus.COMPLETED, 0, 20).getBody().content()).isEmpty();
    }

    @Test
    void unknownUploadIsNotFound() {
        when(batches.findById(1L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.getStatus(1L)).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> service.listRows(1L, null, 0, 20)).isInstanceOf(ApiException.class);
    }

    private void givenBatch() {
        BulkBatchEntity batch = new BulkBatchEntity();
        batch.setDocumentId(7L);
        batch.setFileName("users.csv");
        batch.onCreate();
        batch.onUpdate();
        when(batches.findById(7L)).thenReturn(Optional.of(batch));
    }

    private static BulkUserEntity failedRow() {
        BulkUserEntity row = new BulkUserEntity();
        row.setId(9L);
        row.setDocumentId(7L);
        row.setRowNumber(2);
        row.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        row.setUserData(Map.of("userName", "dup"));
        row.setStatus(BulkRowStatus.FAILED);
        row.setErrorMessage("Email already exists.");
        row.onCreate();
        row.onUpdate();
        return row;
    }
}
