package com.techsophy.tsf.account.acl;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Tenant-scoped fine-grained access control list stored in {@code tenant_<id>.tp_acl}. */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "tp_acl")
public class AclEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "name", nullable = false, length = 100)
    private String name;

    @Column(name = "description", length = 500)
    private String description;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "allowed_context_keys", nullable = false)
    private Map<String, AclContextType> allowedContextKeys = new LinkedHashMap<>();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "read_permissions", nullable = false)
    private List<AclRule> readPermissions = new ArrayList<>();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "update_permissions", nullable = false)
    private List<AclRule> updatePermissions = new ArrayList<>();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "delete_permissions", nullable = false)
    private List<AclRule> deletePermissions = new ArrayList<>();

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
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = Instant.now();
    }
}
