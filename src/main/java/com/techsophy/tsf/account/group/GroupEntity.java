package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.user.SyncStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.List;

/**
 * Schema-agnostic tenant enterprise group stored in {@code tenant_<id>.tp_group}.
 */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "tp_group")
public class GroupEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "name", nullable = false, length = 100)
    private String name;

    @Column(name = "description", length = 500)
    private String description;

    @Column(name = "group_id", length = 64)
    private String groupId;

    @Enumerated(EnumType.STRING)
    @Column(name = "origin", nullable = false, length = 32)
    private GroupOrigin origin = GroupOrigin.AWGMENT_MANAGED;

    @Column(name = "protected_group", nullable = false)
    private boolean protectedGroup = false;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private GroupStatus status = GroupStatus.ACTIVE;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "desired_roles")
    private List<String> desiredRoles;

    @Column(name = "sync_version", nullable = false)
    private Long syncVersion = 1L;

    @Column(name = "synced_version", nullable = false)
    private Long syncedVersion = 0L;

    @Enumerated(EnumType.STRING)
    @Column(name = "sync_status", nullable = false, length = 32)
    private SyncStatus syncStatus = SyncStatus.PENDING_SYNC;

    @Version
    @Column(name = "opt_lock_version", nullable = false)
    private Long optLockVersion;

    @Column(name = "created_by", updatable = false, length = 100)
    private String createdBy;

    @Column(name = "updated_by", length = 100)
    private String updatedBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (this.createdAt == null) {
            this.createdAt = now;
        }
        if (this.updatedAt == null) {
            this.updatedAt = now;
        }
        if (this.origin == null) {
            this.origin = GroupOrigin.AWGMENT_MANAGED;
        }
        if (this.status == null) {
            this.status = GroupStatus.ACTIVE;
        }
        if (this.syncVersion == null) {
            this.syncVersion = 1L;
        }
        if (this.syncedVersion == null) {
            this.syncedVersion = 0L;
        }
        if (this.syncStatus == null) {
            this.syncStatus = SyncStatus.PENDING_SYNC;
        }
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }
}
