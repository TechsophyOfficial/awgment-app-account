package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.bulk.dto.BulkBatchStatusResponse;
import com.techsophy.tsf.account.bulk.dto.BulkRowFailure;
import com.techsophy.tsf.account.bulk.dto.BulkUserResponse;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

@Service
public class BulkUserService {

    private final BulkBatchRepository batchRepository;
    private final BulkUserRepository userRepository;

    private final SecurityAuditService securityAuditService;
    private final BulkRowWriter rowWriter;

    public BulkUserService(BulkBatchRepository batchRepository, BulkUserRepository userRepository,
                           SecurityAuditService securityAuditService, BulkRowWriter rowWriter) {
        this.rowWriter = rowWriter;
        this.securityAuditService = securityAuditService;
        this.batchRepository = batchRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public BulkBatchStatusResponse getStatus(Long documentId) {
        BulkBatchEntity batch = load(documentId);
        Map<BulkRowStatus, Long> counts = new EnumMap<>(BulkRowStatus.class);
        for (Object[] row : userRepository.countByStatus(documentId)) {
            counts.put((BulkRowStatus) row[0], (Long) row[1]);
        }
        List<BulkRowFailure> failures = userRepository
                .findTop100ByDocumentIdAndStatusOrderByRowNumberAsc(documentId, BulkRowStatus.FAILED)
                .stream()
                .map(BulkRowFailure::from)
                .toList();
        List<BulkRowFailure> syncFailures = userRepository.findSyncFailed(documentId).stream()
                .map(BulkRowFailure::from)
                .map(f -> new BulkRowFailure(f.id(), f.rowNumber(), f.userName(),
                        "Saved, but Keycloak sync failed. See GET /accounts/v2/sync/outbox."))
                .toList();
        return new BulkBatchStatusResponse(
                batch.getDocumentId(), batch.getFileName(), batch.getStatus(), batch.getTotalRows(),
                counts.getOrDefault(BulkRowStatus.CREATED, 0L),
                counts.getOrDefault(BulkRowStatus.IN_PROGRESS, 0L),
                counts.getOrDefault(BulkRowStatus.COMPLETED, 0L),
                counts.getOrDefault(BulkRowStatus.FAILED, 0L),
                counts.getOrDefault(BulkRowStatus.CANCELLED, 0L),
                failures, syncFailures, batch.getCreatedAt(), batch.getUpdatedAt());
    }

    @Transactional(readOnly = true)
    public PageResponse<BulkUserResponse> listRows(Long documentId, BulkRowStatus status, int page, int size) {
        load(documentId);
        Pageable pageable = PageRequest.of(page, size, Sort.by("rowNumber"));
        Page<BulkUserEntity> rows = status == null
                ? userRepository.findByDocumentId(documentId, pageable)
                : userRepository.findByDocumentIdAndStatus(documentId, status, pageable);
        return PageResponse.from(rows.map(BulkUserResponse::from));
    }

    /** {@code UC-BULK-03}: removes a staging row only; it never touches a user account. */
    @Transactional
    public void deleteRow(Long id, CallerPrincipal caller) {
        Long documentId = userRepository.findById(id).map(BulkUserEntity::getDocumentId).orElse(null);
        int deleted = userRepository.deleteIfStatusIn(
                id, EnumSet.of(BulkRowStatus.CREATED, BulkRowStatus.FAILED, BulkRowStatus.CANCELLED));
        if (deleted == 0) {
            if (userRepository.existsById(id)) {
                throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION,
                        "A row that is being processed or already completed cannot be deleted.");
            }
            throw new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "Bulk row not found.");
        }
        if (documentId != null) {
            batchRepository.decrementTotalRows(documentId, Instant.now());
            if (!userRepository.existsByDocumentIdAndStatusIn(
                    documentId, EnumSet.of(BulkRowStatus.CREATED, BulkRowStatus.IN_PROGRESS))) {
                rowWriter.refreshBatchStatus(documentId);
            }
        }
        securityAuditService.record("BULK_ROW_DELETE", "BULK_USER", String.valueOf(id),
                AuditOutcome.SUCCESS, caller.subject(), null, Map.of());
    }

    private BulkBatchEntity load(Long documentId) {
        return batchRepository.findById(documentId)
                .orElseThrow(() -> new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "Bulk upload not found."));
    }
}
