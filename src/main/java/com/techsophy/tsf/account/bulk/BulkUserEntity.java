package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.user.IdentitySource;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** One CSV row of a bulk upload, stored in {@code tenant_<id>.tp_bulk_user}. */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "tp_bulk_user")
public class BulkUserEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "document_id", nullable = false, updatable = false)
    private Long documentId;

    @Column(name = "row_number", nullable = false, updatable = false)
    private int rowNumber;

    @Column(name = "provisioning_key", nullable = false, updatable = false, length = 128)
    private String provisioningKey;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_source", nullable = false, length = 32)
    private IdentitySource identitySource;

    @Column(name = "idp_alias", length = 100)
    private String idpAlias;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "user_data", nullable = false)
    private Map<String, Object> userData = new LinkedHashMap<>();

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private BulkRowStatus status = BulkRowStatus.CREATED;

    @Column(name = "created_user_id")
    private Long createdUserId;

    @Column(name = "lease_token")
    private UUID leaseToken;

    @Column(name = "locked_at")
    private Instant lockedAt;

    @Column(name = "locked_by", length = 100)
    private String lockedBy;

    @Column(name = "attempt_count", nullable = false)
    private int attemptCount;

    @Column(name = "error_message", length = 1000)
    private String errorMessage;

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
