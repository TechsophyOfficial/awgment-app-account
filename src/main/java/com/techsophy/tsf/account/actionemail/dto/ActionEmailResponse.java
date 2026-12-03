package com.techsophy.tsf.account.actionemail.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

import com.techsophy.tsf.account.outbox.OutboxStatus;

import java.util.List;

/**
 * Response payload returned with {@code 202 Accepted} when a rate-limited, at-most-once
 * Keycloak action email has been queued in {@code tp_keycloak_outbox} ({@code UC-KC-05..07}).
 */
public record ActionEmailResponse(
        @JsonSerialize(using = ToStringSerializer.class)
        Long userId,
        @JsonSerialize(using = ToStringSerializer.class)
        Long outboxEventId,
        List<String> actions,
        OutboxStatus status,
        long cooldownSeconds,
        int lifespanSeconds
) {

    public ActionEmailResponse {
        actions = actions == null ? List.of() : List.copyOf(actions);
    }
}
