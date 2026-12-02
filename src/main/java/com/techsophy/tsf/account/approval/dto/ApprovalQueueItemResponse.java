package com.techsophy.tsf.account.approval.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserStatus;

import java.time.Instant;

/**
 * Approval queue projection exposing staging identity-verification signals for {@code UC-AUTH-04}.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApprovalQueueItemResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long id,
        String userName,
        String emailId,
        String firstName,
        String lastName,
        String department,
        IdentitySource identitySource,
        String idpAlias,
        UserStatus status,
        boolean emailVerifiedAtStaging,
        boolean idpVerifiedAtStaging,
        ProvisioningMode provisioningMode,
        String rejectionReason,
        Long version,
        Instant createdAt,
        Instant updatedAt
) {

    public static ApprovalQueueItemResponse from(UserEntity entity) {
        return new ApprovalQueueItemResponse(
                entity.getId(),
                entity.getUserName(),
                entity.getEmailId(),
                entity.getFirstName(),
                entity.getLastName(),
                entity.getDepartment(),
                entity.getIdentitySource(),
                entity.getIdpAlias(),
                entity.getStatus(),
                entity.isEmailVerifiedAtStaging(),
                entity.isIdpVerifiedAtStaging(),
                entity.getProvisioningMode(),
                entity.getRejectionReason(),
                entity.getOptLockVersion(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }
}
