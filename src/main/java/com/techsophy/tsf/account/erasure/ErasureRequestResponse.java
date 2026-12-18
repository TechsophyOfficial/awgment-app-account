package com.techsophy.tsf.account.erasure;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import java.time.Instant;

/**
 * API view of an erasure request. Contains no personal data. Ids are sent as strings, like every other response in
 * this API, because JavaScript clients cannot represent 64-bit numbers exactly.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ErasureRequestResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long requestId,
        @JsonSerialize(using = ToStringSerializer.class)
        Long userId,
        UserErasureStatus status,
        Instant requestedAt,
        Instant scheduledFor,
        Instant cancelledAt,
        Instant completedAt
) {

    static ErasureRequestResponse from(UserErasureRequestEntity e) {
        return new ErasureRequestResponse(e.getId(), e.getUserId(), e.getStatus(), e.getRequestedAt(),
                e.getScheduledFor(), e.getCancelledAt(), e.getCompletedAt());
    }
}
