package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.user.SyncStatus;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Tenant-scoped repository for {@link GroupEntity} records in {@code tp_group}.
 */
public interface GroupRepository extends JpaRepository<GroupEntity, Long>, JpaSpecificationExecutor<GroupEntity> {

    Optional<GroupEntity> findByIdAndStatus(Long id, GroupStatus status);

    Optional<GroupEntity> findByGroupId(String groupId);

    List<GroupEntity> findByGroupIdIn(Collection<String> groupIds);

    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("SELECT g FROM GroupEntity g WHERE g.groupId IN :groupIds")
    List<GroupEntity> findByGroupIdInForShare(@Param("groupIds") Collection<String> groupIds);

    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("SELECT g FROM GroupEntity g WHERE g.id IN :ids")
    List<GroupEntity> findByIdInForShare(@Param("ids") Collection<Long> ids);

    List<GroupEntity> findByIdInAndStatus(Collection<Long> ids, GroupStatus status);

    /**
     * Active groups referenced by either their Awgment (Snowflake) id or their Keycloak group id; used to resolve a
     * user's {@code desired_groups} into live memberships for ACL evaluation (tombstoned groups never match).
     */
    @Query("""
            SELECT g FROM GroupEntity g
            WHERE g.status = com.techsophy.tsf.account.group.GroupStatus.ACTIVE
              AND (g.groupId IN :refs OR CAST(g.id AS string) IN :refs)
            """)
    List<GroupEntity> findActiveByIdOrKeycloakIdRefs(@Param("refs") Collection<String> refs);

    @Query("""
            SELECT (COUNT(g) > 0) FROM GroupEntity g
            WHERE LOWER(g.name) = LOWER(:name)
              AND g.status = com.techsophy.tsf.account.group.GroupStatus.ACTIVE
            """)
    boolean existsActiveByNameIgnoreCase(@Param("name") String name);

    @Query("""
            SELECT (COUNT(g) > 0) FROM GroupEntity g
            WHERE LOWER(g.name) = LOWER(:name)
              AND g.id <> :excludeId
              AND g.status = com.techsophy.tsf.account.group.GroupStatus.ACTIVE
            """)
    boolean existsActiveByNameIgnoreCaseAndIdNot(
            @Param("name") String name,
            @Param("excludeId") Long excludeId);

    @Transactional
    default int updateSyncProgress(
            Long id,
            String keycloakGroupId,
            long syncedVersion,
            SyncStatus syncStatus,
            Instant updatedAt) {
        Objects.requireNonNull(syncStatus, "syncStatus must not be null");
        if (syncStatus == SyncStatus.SYNCED) {
            return markSyncSucceeded(id, keycloakGroupId, syncedVersion, updatedAt);
        }
        return markSyncStatus(id, keycloakGroupId, syncedVersion, syncStatus, updatedAt);
    }

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE GroupEntity g
            SET g.groupId = COALESCE(:keycloakGroupId, g.groupId),
                g.optLockVersion = CASE
                    WHEN g.groupId IS NULL AND :keycloakGroupId IS NOT NULL THEN g.optLockVersion + 1L
                    ELSE g.optLockVersion
                END,
                g.syncedVersion = CASE WHEN :syncedVersion > g.syncedVersion THEN :syncedVersion ELSE g.syncedVersion END,
                g.syncStatus = CASE
                    WHEN g.syncVersion <= :syncedVersion THEN com.techsophy.tsf.account.user.SyncStatus.SYNCED
                    ELSE g.syncStatus
                END,
                g.updatedAt = :updatedAt
            WHERE g.id = :id
            """)
    int markSyncSucceeded(
            @Param("id") Long id,
            @Param("keycloakGroupId") String keycloakGroupId,
            @Param("syncedVersion") long syncedVersion,
            @Param("updatedAt") Instant updatedAt);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE GroupEntity g
            SET g.groupId = COALESCE(:keycloakGroupId, g.groupId),
                g.optLockVersion = CASE
                    WHEN g.groupId IS NULL AND :keycloakGroupId IS NOT NULL THEN g.optLockVersion + 1L
                    ELSE g.optLockVersion
                END,
                g.syncedVersion = CASE WHEN :syncedVersion > g.syncedVersion THEN :syncedVersion ELSE g.syncedVersion END,
                g.syncStatus = :syncStatus,
                g.updatedAt = :updatedAt
            WHERE g.id = :id
            """)
    int markSyncStatus(
            @Param("id") Long id,
            @Param("keycloakGroupId") String keycloakGroupId,
            @Param("syncedVersion") long syncedVersion,
            @Param("syncStatus") SyncStatus syncStatus,
            @Param("updatedAt") Instant updatedAt);

    @Query("SELECT g FROM GroupEntity g WHERE g.status = :status AND LOWER(g.name) IN :names")
    List<GroupEntity> findByStatusAndLowerNameIn(
            @Param("status") GroupStatus status, @Param("names") Collection<String> names);
}
