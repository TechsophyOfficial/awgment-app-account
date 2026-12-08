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

    private static final int FLUSH_EVERY = 500;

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
        for (int i = 0; i < rows.size(); i++) {
            entityManager.persist(rows.get(i));
            if ((i + 1) % FLUSH_EVERY == 0) {
                entityManager.flush();
                entityManager.clear();
            }
        }
        securityAuditService.record("BULK_UPLOAD", "BULK_BATCH", String.valueOf(batch.getDocumentId()),
                AuditOutcome.SUCCESS, actorSub, batch.getOperatorId(),
                Map.of("totalRows", batch.getTotalRows(),
                        "rejectedRows", rows.stream().filter(r -> r.getStatus() == BulkRowStatus.FAILED).count()));
    }
}
