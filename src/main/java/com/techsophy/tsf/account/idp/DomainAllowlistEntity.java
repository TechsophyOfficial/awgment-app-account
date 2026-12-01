package com.techsophy.tsf.account.idp;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.persistence.Version;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Tenant-scoped enterprise domain auto-approval policy bound to a {@link TrustedIdpEntity} alias
 * in {@code tp_domain_allowlist}.
 */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(
        name = "tp_domain_allowlist",
        uniqueConstraints = @UniqueConstraint(
                name = "uq_tp_domain_allowlist_domain_idp",
                columnNames = {"domain_name", "idp_alias"}
        )
)
public class DomainAllowlistEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "domain_name", nullable = false, length = 255)
    private String domainName;

    @Column(name = "idp_alias", nullable = false, length = 100)
    private String idpAlias;

    @Column(name = "auto_approve", nullable = false)
    private boolean autoApprove = false;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "default_roles", nullable = false)
    private List<String> defaultRoles = new ArrayList<>();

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
        normalizeFields();
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
        normalizeFields();
    }

    private void normalizeFields() {
        if (this.domainName != null) {
            this.domainName = this.domainName.trim().toLowerCase(Locale.ROOT);
        }
        if (this.defaultRoles == null) {
            this.defaultRoles = new ArrayList<>();
        }
    }
}
