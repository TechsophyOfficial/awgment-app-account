package com.techsophy.tsf.account.acl.dto;

import jakarta.validation.constraints.NotNull;

import java.util.Map;

/** Body of {@code POST /acl/{id}/evaluate-for-subject} ({@code UC-ACL-06}). */
public record DelegatedAclEvaluationRequest(
        @NotNull(message = "subjectUserId is required") Long subjectUserId,
        Map<String, Object> context
) {
}
