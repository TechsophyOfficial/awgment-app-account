package com.techsophy.tsf.account.erasure;

import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/** Repository for {@link UserErasureRequestEntity}. */
public interface UserErasureRequestRepository extends JpaRepository<UserErasureRequestEntity, Long> {

    /** Row lock, so two replicas cannot process the same request. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT r FROM UserErasureRequestEntity r WHERE r.id = :id")
    Optional<UserErasureRequestEntity> findByIdForUpdate(@Param("id") Long id);

    Optional<UserErasureRequestEntity> findFirstByUserIdOrderByRequestedAtDesc(Long userId);

    boolean existsByUserIdAndStatusIn(Long userId, Collection<UserErasureStatus> statuses);

    Optional<UserErasureRequestEntity> findByUserIdAndStatus(Long userId, UserErasureStatus status);

    @Query("SELECT r FROM UserErasureRequestEntity r WHERE r.status = :status AND r.scheduledFor <= :now "
            + "ORDER BY r.scheduledFor ASC")
    List<UserErasureRequestEntity> findDue(
            @Param("status") UserErasureStatus status, @Param("now") Instant now, Pageable pageable);

    List<UserErasureRequestEntity> findByStatusOrderByAnonymisedAtAsc(UserErasureStatus status, Pageable pageable);
}
