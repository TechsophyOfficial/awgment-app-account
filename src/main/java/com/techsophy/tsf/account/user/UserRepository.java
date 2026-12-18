package com.techsophy.tsf.account.user;

import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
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
 * Tenant-scoped repository for {@link UserEntity} records in {@code tp_user}.
 */
public interface UserRepository extends JpaRepository<UserEntity, Long>, JpaSpecificationExecutor<UserEntity> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM UserEntity u WHERE u.id = :id")
    Optional<UserEntity> findByIdForUpdate(@Param("id") Long id);

    Optional<UserEntity> findByKeycloakSub(String keycloakSub);

    List<UserEntity> findByKeycloakSubIn(Collection<String> keycloakSubs);

    Optional<UserEntity> findByUserNameIgnoreCase(String userName);

    Optional<UserEntity> findByEmailIdIgnoreCase(String emailId);

    @Query("""
            SELECT u FROM UserEntity u
            WHERE LOWER(u.emailId) = LOWER(:emailId)
              AND u.keycloakSub IS NULL
              AND u.status = com.techsophy.tsf.account.user.UserStatus.ACTIVE
              AND u.identitySource = com.techsophy.tsf.account.user.IdentitySource.EXTERNAL_IDP
              AND u.idpAlias = :idpAlias
            """)
    Optional<UserEntity> findPreStagedExternalUser(
            @Param("emailId") String emailId,
            @Param("idpAlias") String idpAlias);

    Page<UserEntity> findByStatus(UserStatus status, Pageable pageable);

    @Query("SELECT (COUNT(u) > 0) FROM UserEntity u WHERE LOWER(u.userName) = LOWER(:userName)")
    boolean existsByUserNameIgnoreCase(@Param("userName") String userName);

    @Query("""
            SELECT (COUNT(u) > 0) FROM UserEntity u
            WHERE LOWER(u.userName) = LOWER(:userName)
              AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, com.techsophy.tsf.account.user.UserStatus.DISABLED)
            """)
    boolean existsActiveOrDisabledByUserName(@Param("userName") String userName);

    @Query("""
            SELECT (COUNT(u) > 0) FROM UserEntity u
            WHERE LOWER(u.userName) = LOWER(:userName)
              AND u.id <> :excludeId
              AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, com.techsophy.tsf.account.user.UserStatus.DISABLED)
            """)
    boolean existsActiveOrDisabledByUserNameAndIdNot(
            @Param("userName") String userName,
            @Param("excludeId") Long excludeId);

    @Query("""
            SELECT (COUNT(u) > 0) FROM UserEntity u
            WHERE LOWER(u.emailId) = LOWER(:emailId)
              AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, com.techsophy.tsf.account.user.UserStatus.DISABLED)
            """)
    boolean existsActiveOrDisabledByEmail(@Param("emailId") String emailId);

    @Query("""
            SELECT (COUNT(u) > 0) FROM UserEntity u
            WHERE LOWER(u.emailId) = LOWER(:emailId)
              AND u.id <> :excludeId
              AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, com.techsophy.tsf.account.user.UserStatus.DISABLED)
            """)
    boolean existsActiveOrDisabledByEmailAndIdNot(
            @Param("emailId") String emailId,
            @Param("excludeId") Long excludeId);

    @Transactional
    default int updateSyncProgress(
            Long id,
            String keycloakSub,
            long syncedVersion,
            SyncStatus syncStatus,
            Instant updatedAt) {
        Objects.requireNonNull(syncStatus, "syncStatus must not be null");
        if (syncStatus == SyncStatus.SYNCED) {
            return markSyncSucceeded(id, keycloakSub, syncedVersion, updatedAt);
        }
        return markSyncStatus(id, keycloakSub, syncedVersion, syncStatus, updatedAt);
    }

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE UserEntity u
            SET u.keycloakSub = COALESCE(:keycloakSub, u.keycloakSub),
                u.syncedVersion = CASE WHEN :syncedVersion > u.syncedVersion THEN :syncedVersion ELSE u.syncedVersion END,
                u.syncStatus = CASE
                    WHEN u.syncVersion <= :syncedVersion THEN com.techsophy.tsf.account.user.SyncStatus.SYNCED
                    ELSE u.syncStatus
                END,
                u.updatedAt = :updatedAt
            WHERE u.id = :id
            """)
    int markSyncSucceeded(
            @Param("id") Long id,
            @Param("keycloakSub") String keycloakSub,
            @Param("syncedVersion") long syncedVersion,
            @Param("updatedAt") Instant updatedAt);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE UserEntity u
            SET u.keycloakSub = COALESCE(:keycloakSub, u.keycloakSub),
                u.syncedVersion = CASE WHEN :syncedVersion > u.syncedVersion THEN :syncedVersion ELSE u.syncedVersion END,
                u.syncStatus = :syncStatus,
                u.updatedAt = :updatedAt
            WHERE u.id = :id
            """)
    int markSyncStatus(
            @Param("id") Long id,
            @Param("keycloakSub") String keycloakSub,
            @Param("syncedVersion") long syncedVersion,
            @Param("syncStatus") SyncStatus syncStatus,
            @Param("updatedAt") Instant updatedAt);

    /** Lower-cased user names already taken by an active or disabled user. */
    @Query("SELECT LOWER(u.userName) FROM UserEntity u WHERE LOWER(u.userName) IN :userNames"
            + " AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, "
            + "com.techsophy.tsf.account.user.UserStatus.DISABLED)")
    List<String> findExistingUserNames(@Param("userNames") Collection<String> userNames);

    /** Lower-cased emails already taken by an active or disabled user. */
    @Query("SELECT LOWER(u.emailId) FROM UserEntity u WHERE LOWER(u.emailId) IN :emails"
            + " AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, "
            + "com.techsophy.tsf.account.user.UserStatus.DISABLED)")
    List<String> findExistingEmails(@Param("emails") Collection<String> emails);

    Optional<UserEntity> findByProvisioningKey(String provisioningKey);

    List<UserEntity> findByProvisioningKeyIn(Collection<String> provisioningKeys);

    /** Mobile numbers (spacing and punctuation removed) already used by an active or disabled user. */
    @Query("SELECT FUNCTION('translate', u.mobileNumber, ' -.()', '') FROM UserEntity u "
            + "WHERE u.mobileNumber IS NOT NULL AND FUNCTION('translate', u.mobileNumber, ' -.()', '') IN :mobiles"
            + " AND u.status IN (com.techsophy.tsf.account.user.UserStatus.ACTIVE, "
            + "com.techsophy.tsf.account.user.UserStatus.DISABLED)")
    List<String> findExistingMobileKeys(@Param("mobiles") Collection<String> mobiles);

    /** Clears {@code created_by} (not updatable through the entity) when it holds the erased user's own subject. */
    @org.springframework.data.jpa.repository.Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("UPDATE UserEntity u SET u.createdBy = NULL WHERE u.id = :id AND u.createdBy = :subject")
    int clearCreatedByIfSubject(@Param("id") Long id, @Param("subject") String subject);
}
