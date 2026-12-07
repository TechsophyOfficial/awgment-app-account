package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.acl.dto.AclDecision;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * Evaluates one ordered permission list against an {@link AclEvaluationView}. Rules are visited strictly in array
 * index order {@code 0..N-1}; the first rule whose matcher accepts the principal decides. No match yields
 * {@code undefined} (a deny for consumers). Any error while matching or rendering a rule that has been reached fails
 * CLOSED with {@code deny} and never falls through to a later rule (which could otherwise be an {@code allow}).
 */
@Slf4j
@Component
public class AclEvaluator {

    private final LeafSafeTemplateRenderer renderer;

    public AclEvaluator(LeafSafeTemplateRenderer renderer) {
        this.renderer = renderer;
    }

    public AclDecision evaluate(List<AclRule> rules, AclEvaluationView view) {
        if (rules == null || rules.isEmpty()) {
            return AclDecision.undefined();
        }
        for (int i = 0; i < rules.size(); i++) {
            try {
                AclRule rule = rules.get(i);
                if (!matches(rule, view)) {
                    continue;
                }
                Map<String, Object> details = renderer.render(rule.additionalDetails(), view.templateModel());
                return AclDecision.of(rule.decision(), details);
            } catch (RuntimeException ex) {
                log.warn("ACL rule {} failed during evaluation; failing closed (deny): {}", i, ex.toString());
                return AclDecision.failClosedDeny();
            }
        }
        return AclDecision.undefined();
    }

    static boolean matches(AclRule rule, AclEvaluationView view) {
        if (rule == null || rule.ruleType() == null) {
            throw new IllegalStateException("rule without ruleType");
        }
        if (!"allow".equals(rule.decision()) && !"deny".equals(rule.decision())) {
            throw new IllegalStateException("rule with invalid decision");
        }
        List<String> data = rule.data() == null ? List.of() : rule.data();
        return switch (rule.ruleType()) {
            case ALL -> true;
            case SYSTEM -> view.systemService();
            case USERS -> !view.serviceAccount() && view.username() != null && data.contains(view.username());
            case GROUPS -> !view.serviceAccount() && view.groups().stream().anyMatch(data::contains);
            case ROLES -> view.roles().stream().anyMatch(data::contains);
        };
    }
}
