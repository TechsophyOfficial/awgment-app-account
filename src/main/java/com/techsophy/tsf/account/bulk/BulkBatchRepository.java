package com.techsophy.tsf.account.bulk;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface BulkBatchRepository extends JpaRepository<BulkBatchEntity, Long> {
    List<BulkBatchEntity> findByStatusInOrderByCreatedAtAsc(Collection<BulkBatchStatus> statuses);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE BulkBatchEntity b SET b.status = :status, b.updatedAt = :now
            WHERE b.documentId = :documentId
              AND b.status <> com.techsophy.tsf.account.bulk.BulkBatchStatus.CANCELLED_AUTH_REVOKED
            """)
    int setStatusUnlessRevoked(@Param("documentId") Long documentId, @Param("status") BulkBatchStatus status,
                               @Param("now") Instant now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("UPDATE BulkBatchEntity b SET b.totalRows = b.totalRows - 1, b.updatedAt = :now "
            + "WHERE b.documentId = :documentId")
    int decrementTotalRows(@Param("documentId") Long documentId, @Param("now") Instant now);
}
