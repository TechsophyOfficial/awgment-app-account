package com.techsophy.tsf.account.group.dto;

/**
 * Result summary for {@code POST /accounts/v2/groups/sync} ({@code UC-GRP-06}).
 * {@code removed} counts groups that no longer exist in Keycloak and were marked deleted here.
 */
public record GroupSyncResponse(
        int created,
        int updated,
        int skippedPendingSync,
        int removed,
        int total
) {
}
