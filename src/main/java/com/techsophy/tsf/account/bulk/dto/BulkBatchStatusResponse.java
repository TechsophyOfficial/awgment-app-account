package com.techsophy.tsf.account.bulk.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import com.techsophy.tsf.account.bulk.BulkBatchStatus;

import java.time.Instant;
import java.util.List;

/** Progress of one upload, including every failed row and its reason ({@code UC-BULK-02}). */
public record BulkBatchStatusResponse(
        @JsonSerialize(using = ToStringSerializer.class) Long documentId,
        String fileName,
        BulkBatchStatus status,
        int totalRows,
        long created,
        long inProgress,
        long completed,
        long failed,
        long cancelled,
        List<BulkRowFailure> failures,
        List<BulkRowFailure> syncFailures,
        Instant createdAt,
        Instant updatedAt
) {
}
