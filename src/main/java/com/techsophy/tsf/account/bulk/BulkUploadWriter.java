package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;

/** Saves the upload and all its rows in one database transaction: everything or nothing. */
@Component
public class BulkUploadWriter {

    @PersistenceContext
    private EntityManager entityManager;
    private final SecurityAuditService securityAuditService;

    public BulkUploadWriter(SecurityAuditService securityAuditService) {
        this.securityAuditService = securityAuditService;
    }

    @Transactional
    public void save(BulkBatchEntity batch, List<BulkUserEntity> rows, String actorSub) {
        entityManager.persist(batch);
        entityManager.flush();
        rows.forEach(entityManager::persist);
        securityAuditService.record("BULK_UPLOAD", "BULK_BATCH", String.valueOf(batch.getDocumentId()),
                AuditOutcome.SUCCESS, actorSub, batch.getOperatorId(),
                Map.of("totalRows", batch.getTotalRows(),
                        "rejectedRows", rows.stream().filter(r -> r.getStatus() == BulkRowStatus.FAILED).count()));
    }
}
