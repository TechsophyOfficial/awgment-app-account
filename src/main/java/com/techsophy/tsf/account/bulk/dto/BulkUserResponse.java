package com.techsophy.tsf.account.bulk.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import com.techsophy.tsf.account.bulk.BulkRowStatus;
import com.techsophy.tsf.account.bulk.BulkUserEntity;
import com.techsophy.tsf.account.user.IdentitySource;

import java.util.Map;

/** One staged row. Lease and worker fields are internal and never exposed. */
public record BulkUserResponse(
        @JsonSerialize(using = ToStringSerializer.class) Long id,
        @JsonSerialize(using = ToStringSerializer.class) Long documentId,
        int rowNumber,
        BulkRowStatus status,
        IdentitySource identitySource,
        String idpAlias,
        Map<String, Object> userData,
        @JsonSerialize(using = ToStringSerializer.class) Long createdUserId,
        String errorMessage
) {

    public static BulkUserResponse from(BulkUserEntity e) {
        Map<String, Object> userData = new java.util.LinkedHashMap<>(e.getUserData());
        // keys starting with _ are internal bookkeeping
        userData.keySet().removeIf(key -> key.startsWith("_"));
        return new BulkUserResponse(
                e.getId(), e.getDocumentId(), e.getRowNumber(), e.getStatus(), e.getIdentitySource(),
                e.getIdpAlias(), userData, e.getCreatedUserId(), e.getErrorMessage());
    }
}
