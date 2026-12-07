package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AclDefinitionValidatorTest {

    private final AclDefinitionValidator validator = new AclDefinitionValidator(new LeafSafeTemplateRenderer());
    private static final List<AclRule> NONE = List.of();

    private static AclRule rule(String decision, AclRuleType type, List<String> data, Map<String, Object> details) {
        return new AclRule(decision, type, data, details);
    }

    private void assertInvalid(Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(ApiException.class,
                e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
    }

    private AclDefinitionValidator.Normalized ok(List<AclRule> read) {
        return validator.validate(Map.of(), read, NONE, NONE);
    }

    @Test
    void normalizesDecisionCaseAndDeduplicatesTrimmedData() {
        var out = ok(List.of(rule(" ALLOW ", AclRuleType.USERS, List.of(" a ", "a", "b"), null)));
        AclRule r = out.read().get(0);
        assertThat(r.decision()).isEqualTo("allow");
        assertThat(r.data()).containsExactly("a", "b");
    }

    @Test
    void systemAndAllRulesMustNotCarryDataAndNormalizeToEmptyList() {
        assertThat(ok(List.of(rule("deny", AclRuleType.ALL, null, null))).read().get(0).data()).isEmpty();
        assertThat(ok(List.of(rule("deny", AclRuleType.SYSTEM, List.of(), null))).read().get(0).data()).isEmpty();
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of("x"), null))));
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.SYSTEM, List.of("x"), null))));
    }

    @Test
    void operandRulesRequireValidData() {
        for (AclRuleType t : List.of(AclRuleType.USERS, AclRuleType.GROUPS, AclRuleType.ROLES)) {
            assertInvalid(() -> ok(List.of(rule("allow", t, null, null))));
            assertInvalid(() -> ok(List.of(rule("allow", t, List.of(), null))));
            assertInvalid(() -> ok(List.of(rule("allow", t, List.of(" "), null))));
            assertInvalid(() -> ok(List.of(rule("allow", t, List.of("a\nb"), null))));
            assertInvalid(() -> ok(List.of(rule("allow", t, List.of("x".repeat(256)), null))));
            List<String> tooMany = new ArrayList<>();
            for (int i = 0; i < 101; i++) {
                tooMany.add("v" + i);
            }
            assertInvalid(() -> ok(List.of(rule("allow", t, tooMany, null))));
            List<String> withNull = new ArrayList<>();
            withNull.add(null);
            assertInvalid(() -> ok(List.of(rule("allow", t, withNull, null))));
        }
    }

    @Test
    void decisionAndRuleTypeAreMandatory() {
        assertInvalid(() -> ok(List.of(rule("maybe", AclRuleType.ALL, List.of(), null))));
        assertInvalid(() -> ok(List.of(rule(null, AclRuleType.ALL, List.of(), null))));
        assertInvalid(() -> ok(List.of(rule("allow", null, List.of(), null))));
        assertInvalid(() -> ok(java.util.Collections.singletonList(null)));
        assertInvalid(() -> validator.validate(Map.of(), null, NONE, NONE));
    }

    @Test
    void ruleCountIsBounded() {
        List<AclRule> rules = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            rules.add(rule("allow", AclRuleType.ALL, List.of(), null));
        }
        assertInvalid(() -> ok(rules));
        assertThat(ok(rules.subList(0, 100)).read()).hasSize(100);
    }

    @Test
    void additionalDetailsAreBoundedInSizeDepthAndType() {
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(),
                Map.of("a", Map.of("b", Map.of("c", Map.of("d", "x"))))))));
        Map<String, Object> d4 = Map.of("a", Map.of("b", Map.of("c", "x")));
        assertThat(ok(List.of(rule("allow", AclRuleType.ALL, List.of(), d4))).read()).hasSize(1);
        Map<String, Object> big = new LinkedHashMap<>();
        for (int i = 0; i < 10; i++) {
            big.put("k" + i, "v".repeat(500));
        }
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(), big))));
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(), Map.of("x", new Object())))));
        Map<Object, Object> badKeys = new HashMap<>();
        badKeys.put(1, "x");
        @SuppressWarnings({"unchecked", "rawtypes"})
        Map<String, Object> raw = (Map) badKeys;
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(), raw))));
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(), Map.of(" ", "x")))));
    }

    @Test
    void templatesAreCompiledAndDryRunAtWriteTime() {
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(),
                Map.of("x", "<request.username.class>")))));
        assertInvalid(() -> ok(List.of(rule("allow", AclRuleType.ALL, List.of(), Map.of("x", "<request.username")))));
        var good = validator.validate(Map.of("region", AclContextType.STRING),
                List.of(rule("allow", AclRuleType.ALL, List.of(),
                        Map.of("r", "<request.context.region>", "roles", "<request.roles>"))), NONE, NONE);
        assertThat(good.read()).hasSize(1);
    }

    @Test
    void allowedContextKeysSchemaIsValidated() {
        assertThat(validator.validate(null, NONE, NONE, NONE).allowedContextKeys()).isEmpty();
        assertThat(validator.validate(Map.of("amount", AclContextType.NUMBER), NONE, NONE, NONE)
                .allowedContextKeys()).containsEntry("amount", AclContextType.NUMBER);
        assertInvalid(() -> validator.validate(Map.of("bad key", AclContextType.STRING), NONE, NONE, NONE));
        Map<String, AclContextType> nullType = new HashMap<>();
        nullType.put("k", null);
        assertInvalid(() -> validator.validate(nullType, NONE, NONE, NONE));
        Map<String, AclContextType> many = new HashMap<>();
        for (int i = 0; i < 51; i++) {
            many.put("k" + i, AclContextType.STRING);
        }
        assertInvalid(() -> validator.validate(many, NONE, NONE, NONE));
    }
}
