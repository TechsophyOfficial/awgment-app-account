package com.techsophy.tsf.account.acl.dto;

import java.util.Map;

/**
 * Body of {@code POST /acl/{id}/evaluate-for-subject} ({@code UC-ACL-06}).
 * {@code subjectUserId} is required for a service account and optional for an {@code act} token, where the subject is
 * the token's own user (if given it must match).
 */
public record DelegatedAclEvaluationRequest(
        Long subjectUserId,
        Map<String, Object> context
) {
}
