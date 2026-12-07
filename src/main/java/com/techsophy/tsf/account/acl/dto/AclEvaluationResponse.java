package com.techsophy.tsf.account.acl.dto;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;

/** Result of an ACL evaluation for the read, update and delete permissions ({@code UC-ACL-05/06}). */
public record AclEvaluationResponse(
        @JsonSerialize(using = ToStringSerializer.class) Long id,
        String name,
        AclDecision read,
        AclDecision update,
        AclDecision delete
) {
}
