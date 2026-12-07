package com.techsophy.tsf.account.acl.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Map;

/**
 * Outcome of evaluating one permission list. {@code decision} is {@code allow}, {@code deny} or {@code undefined};
 * {@code effectiveAllowed} is true ONLY for {@code allow}, so {@code undefined} is always a deny for consumers.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AclDecision(String decision, boolean effectiveAllowed, Map<String, Object> additionalDetails) {

    public static final String ALLOW = "allow";
    public static final String DENY = "deny";
    public static final String UNDEFINED = "undefined";

    public static AclDecision of(String decision, Map<String, Object> additionalDetails) {
        return new AclDecision(decision, ALLOW.equals(decision), additionalDetails);
    }

    public static AclDecision undefined() {
        return new AclDecision(UNDEFINED, false, null);
    }

    public static AclDecision failClosedDeny() {
        return new AclDecision(DENY, false, null);
    }
}
