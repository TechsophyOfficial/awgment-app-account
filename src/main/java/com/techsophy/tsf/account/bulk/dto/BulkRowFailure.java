package com.techsophy.tsf.account.bulk.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import com.techsophy.tsf.account.bulk.BulkUserEntity;

/** Why one CSV row was not imported. */
public record BulkRowFailure(
        @JsonSerialize(using = ToStringSerializer.class) Long id,
        int rowNumber,
        String userName,
        String reason
) {

    public static BulkRowFailure from(BulkUserEntity e) {
        Object userName = e.getUserData().get("userName");
        return new BulkRowFailure(
                e.getId(), e.getRowNumber(), userName == null ? null : userName.toString(), e.getErrorMessage());
    }
}
