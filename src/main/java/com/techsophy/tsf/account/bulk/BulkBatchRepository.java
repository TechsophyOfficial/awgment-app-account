package com.techsophy.tsf.account.bulk;

import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BulkBatchRepository extends JpaRepository<BulkBatchEntity, Long> {
    List<BulkBatchEntity> findByStatusInOrderByCreatedAtAsc(Collection<BulkBatchStatus> statuses);
}
