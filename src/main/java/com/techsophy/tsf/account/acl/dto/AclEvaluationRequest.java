package com.techsophy.tsf.account.acl.dto;

import java.util.Map;

/** Body of {@code POST /acl/{id}/evaluate}; {@code context} is accepted only from trusted service accounts. */
public record AclEvaluationRequest(Map<String, Object> context) {
}
