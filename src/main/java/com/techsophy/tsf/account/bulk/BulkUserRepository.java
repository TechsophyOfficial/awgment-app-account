package com.techsophy.tsf.account.bulk;

import java.util.UUID;
import java.time.Instant;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.jpa.repository.Lock;
import jakarta.persistence.QueryHint;
import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;

public interface BulkUserRepository extends JpaRepository<BulkUserEntity, Long> {

    /** Rows that created the given user; their uploaded data holds personal data. */
    java.util.List<BulkUserEntity> findByCreatedUserId(Long createdUserId);

    /** Rows of {status, count} for one batch. */
    @Query("SELECT u.status, COUNT(u) FROM BulkUserEntity u WHERE u.documentId = :documentId GROUP BY u.status")
    List<Object[]> countByStatus(@Param("documentId") Long documentId);

    /** Bounded preview for the status response; the row listing pages through the rest. */
    List<BulkUserEntity> findTop100ByDocumentIdAndStatusOrderByRowNumberAsc(Long documentId, BulkRowStatus status);

    List<BulkUserEntity> findByDocumentIdAndStatusIn(Long documentId, Collection<BulkRowStatus> statuses);

    Page<BulkUserEntity> findByDocumentId(Long documentId, Pageable pageable);

    Page<BulkUserEntity> findByDocumentIdAndStatus(Long documentId, BulkRowStatus status, Pageable pageable);

    /** Atomic: a row the worker has claimed in the meantime is not deleted. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("DELETE FROM BulkUserEntity u WHERE u.id = :id AND u.status IN :statuses")
    int deleteIfStatusIn(@Param("id") Long id, @Param("statuses") Collection<BulkRowStatus> statuses);

    /** Locks claimable rows, skipping rows another worker holds. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @QueryHints(@QueryHint(name = "jakarta.persistence.lock.timeout", value = "-2"))
    @Query("""
            SELECT u FROM BulkUserEntity u
            WHERE u.documentId = :documentId
              AND (u.status = com.techsophy.tsf.account.bulk.BulkRowStatus.CREATED
                   OR (u.status = com.techsophy.tsf.account.bulk.BulkRowStatus.IN_PROGRESS AND u.lockedAt < :expired))
            ORDER BY u.rowNumber
            """)
    List<BulkUserEntity> lockClaimable(
            @Param("documentId") Long documentId, @Param("expired") Instant expired, Pageable pageable);

    /** Fenced transition of a claimed row: 0 means the lease was lost. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE BulkUserEntity u SET u.status = :status, u.createdUserId = :userId, u.errorMessage = :error,
                   u.leaseToken = null, u.lockedAt = null, u.lockedBy = null, u.updatedAt = :now
            WHERE u.id = :id AND u.leaseToken = :token
            """)
    int finish(@Param("id") Long id, @Param("token") UUID token, @Param("status") BulkRowStatus status,
               @Param("userId") Long userId, @Param("error") String error, @Param("now") Instant now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE BulkUserEntity u SET u.status = com.techsophy.tsf.account.bulk.BulkRowStatus.CREATED,
                   u.attemptCount = :attempts, u.leaseToken = null, u.lockedAt = null, u.lockedBy = null,
                   u.updatedAt = :now
            WHERE u.id = :id AND u.leaseToken = :token
            """)
    int release(@Param("id") Long id, @Param("token") UUID token, @Param("attempts") int attempts,
                @Param("now") Instant now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE BulkUserEntity u SET u.status = :to, u.errorMessage = :error, u.leaseToken = null,
                   u.lockedAt = null, u.lockedBy = null, u.updatedAt = :now
            WHERE u.documentId = :documentId AND u.status IN :from
            """)
    int moveAll(@Param("documentId") Long documentId, @Param("from") Collection<BulkRowStatus> from,
                @Param("to") BulkRowStatus to, @Param("error") String error, @Param("now") Instant now);

    boolean existsByDocumentIdAndStatusIn(Long documentId, Collection<BulkRowStatus> statuses);

    @Query("""
            SELECT b FROM BulkUserEntity b, UserEntity u
            WHERE b.createdUserId = u.id AND b.documentId = :documentId
              AND u.syncStatus = com.techsophy.tsf.account.user.SyncStatus.SYNC_FAILED
            ORDER BY b.rowNumber
            LIMIT 100
            """)
    List<BulkUserEntity> findSyncFailed(@Param("documentId") Long documentId);
}
