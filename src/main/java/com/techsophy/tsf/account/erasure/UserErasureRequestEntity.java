package com.techsophy.tsf.account.erasure;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/** A right-to-erasure request. Holds no personal data; see {@code V11__user_erasure.sql}. */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "tp_user_erasure_request")
public class UserErasureRequestEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private Long userId;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private UserErasureStatus status = UserErasureStatus.SCHEDULED;

    @Column(name = "requested_by", length = 100)
    private String requestedBy;

    @Column(name = "requested_at", nullable = false)
    private Instant requestedAt;

    @Column(name = "scheduled_for", nullable = false)
    private Instant scheduledFor;

    @Column(name = "cancelled_by", length = 100)
    private String cancelledBy;

    @Column(name = "cancelled_at")
    private Instant cancelledAt;

    @Column(name = "anonymised_at")
    private Instant anonymisedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    /** Kept only until the Keycloak user is deleted, then cleared. */
    @Column(name = "keycloak_sub", length = 64)
    private String keycloakSub;

    @Column(name = "attempt_count", nullable = false)
    private int attemptCount;

    @Column(name = "last_error", length = 500)
    private String lastError;
}
