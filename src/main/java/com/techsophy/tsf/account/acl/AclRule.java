package com.techsophy.tsf.account.acl;

import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.validation.constraints.NotNull;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One ordered rule inside an ACL permission list. Rules are evaluated strictly in array order and the first match
 * wins ({@code decision} is {@code allow} or {@code deny}). {@code data} carries the matcher operands (usernames,
 * group ids or role names) and must be empty for {@code SYSTEM}/{@code ALL}. {@code additionalDetails} is a bounded
 * JSON tree whose string leaves are StringTemplate v4 templates rendered leaf-by-leaf on evaluation.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AclRule(
        @NotNull(message = "rule decision is required") String decision,
        @NotNull(message = "rule ruleType is required") AclRuleType ruleType,
        List<String> data,
        Map<String, Object> additionalDetails
) {

    public AclRule {
        data = data == null ? null : new ArrayList<>(data);
        additionalDetails = additionalDetails == null ? null : new LinkedHashMap<>(additionalDetails);
    }
}
