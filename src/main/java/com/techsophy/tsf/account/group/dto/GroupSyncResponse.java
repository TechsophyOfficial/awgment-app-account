package com.techsophy.tsf.account.group.dto;

/**
 * Result summary for {@code POST /accounts/v2/groups/sync} ({@code UC-GRP-06}).
 */
public record GroupSyncResponse(
        int created,
        int updated,
        int skippedPendingSync,
        int total
) {
}
