package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.acl.dto.AclDecision;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AclEvaluatorTest {

    private final AclEvaluator evaluator = new AclEvaluator(new LeafSafeTemplateRenderer());

    private static AclEvaluationView human() {
        return new AclEvaluationView("7", "alice", "hr", Map.of(), List.of("viewer"), List.of("g1", "kc-1"),
                Map.of(), false, false);
    }

    private static AclEvaluationView service(boolean system) {
        return new AclEvaluationView(null, null, null, Map.of(), List.of("awgment-account-read"), List.of(),
                Map.of(), true, system);
    }

    private static AclRule rule(String decision, AclRuleType type, List<String> data, Map<String, Object> details) {
        return new AclRule(decision, type, data, details);
    }

    @Test
    void firstMatchWinsInArrayOrderDenyBeforeAllow() {
        List<AclRule> rules = List.of(
                rule("deny", AclRuleType.USERS, List.of("alice"), null),
                rule("allow", AclRuleType.ALL, List.of(), null));
        AclDecision d = evaluator.evaluate(rules, human());
        assertThat(d.decision()).isEqualTo("deny");
        assertThat(d.effectiveAllowed()).isFalse();
    }

    @Test
    void firstMatchWinsInArrayOrderAllowBeforeDeny() {
        List<AclRule> rules = List.of(
                rule("allow", AclRuleType.ROLES, List.of("viewer"), Map.of("why", "role <request.username>")),
                rule("deny", AclRuleType.ALL, List.of(), null));
        AclDecision d = evaluator.evaluate(rules, human());
        assertThat(d.decision()).isEqualTo("allow");
        assertThat(d.effectiveAllowed()).isTrue();
        assertThat(d.additionalDetails()).containsEntry("why", "role alice");
    }

    @Test
    void unmatchedOrEmptyRulesYieldUndefinedWhichIsNeverAllowed() {
        AclDecision none = evaluator.evaluate(
                List.of(rule("allow", AclRuleType.USERS, List.of("bob"), null)), human());
        assertThat(none.decision()).isEqualTo("undefined");
        assertThat(none.effectiveAllowed()).isFalse();
        assertThat(evaluator.evaluate(List.of(), human()).decision()).isEqualTo("undefined");
        assertThat(evaluator.evaluate(null, human()).effectiveAllowed()).isFalse();
    }

    @Test
    void usersRuleMatchesExactCaseSensitiveUsername() {
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.USERS, List.of("alice"), null)), human())
                .effectiveAllowed()).isTrue();
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.USERS, List.of("ALICE"), null)), human())
                .effectiveAllowed()).isFalse();
        // a numeric username rule must not match by user id
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.USERS, List.of("7"), null)), human())
                .effectiveAllowed()).isFalse();
    }

    @Test
    void groupsRuleMatchesAwgmentIdOrKeycloakId() {
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.GROUPS, List.of("g1"), null)), human())
                .effectiveAllowed()).isTrue();
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.GROUPS, List.of("kc-1"), null)), human())
                .effectiveAllowed()).isTrue();
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.GROUPS, List.of("g2"), null)), human())
                .effectiveAllowed()).isFalse();
    }

    @Test
    void systemRuleMatchesOnlyVerifiedServiceWithSystemAuthority() {
        List<AclRule> rules = List.of(rule("allow", AclRuleType.SYSTEM, List.of(), null));
        assertThat(evaluator.evaluate(rules, service(true)).effectiveAllowed()).isTrue();
        assertThat(evaluator.evaluate(rules, service(false)).decision()).isEqualTo("undefined");
        assertThat(evaluator.evaluate(rules, human()).decision()).isEqualTo("undefined");
    }

    @Test
    void serviceAccountsNeverMatchUsersOrGroupsButMayMatchRolesAndAll() {
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.USERS, List.of("alice"), null)),
                new AclEvaluationView(null, "alice", null, Map.of(), List.of(), List.of(), Map.of(), true, false))
                .decision()).isEqualTo("undefined");
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.GROUPS, List.of("g1"), null)),
                new AclEvaluationView(null, null, null, Map.of(), List.of(), List.of("g1"), Map.of(), true, false))
                .decision()).isEqualTo("undefined");
        assertThat(evaluator.evaluate(
                List.of(rule("allow", AclRuleType.ROLES, List.of("awgment-account-read"), null)), service(false))
                .effectiveAllowed()).isTrue();
        assertThat(evaluator.evaluate(List.of(rule("allow", AclRuleType.ALL, List.of(), null)), service(false))
                .effectiveAllowed()).isTrue();
    }

    @Test
    void renderErrorOnAReachedRuleFailsClosedAndNeverFallsThroughToLaterAllow() {
        List<AclRule> rules = List.of(
                rule("allow", AclRuleType.ALL, List.of(), Map.of("x", "<request.username.class>")),
                rule("allow", AclRuleType.ALL, List.of(), null));
        AclDecision d = evaluator.evaluate(rules, human());
        assertThat(d.decision()).isEqualTo("deny");
        assertThat(d.effectiveAllowed()).isFalse();
        assertThat(d.additionalDetails()).isNull();
    }

    @Test
    void corruptStoredRulesFailClosed() {
        assertThat(evaluator.evaluate(List.of(rule("maybe", AclRuleType.ALL, List.of(), null)), human())
                .effectiveAllowed()).isFalse();
        assertThat(evaluator.evaluate(List.of(rule("allow", null, List.of(), null)), human()).decision())
                .isEqualTo("deny");
        assertThat(evaluator.evaluate(java.util.Collections.singletonList(null), human()).decision())
                .isEqualTo("deny");
    }

    @Test
    void clientRolesTemplateYieldsRealJsonArrayEndToEnd() {
        AclDecision d = evaluator.evaluate(List.of(rule("allow", AclRuleType.ALL, List.of(),
                Map.of("roles", "<request.roles>"))), human());
        assertThat(d.additionalDetails().get("roles")).isEqualTo(List.of("viewer"));
    }
}
