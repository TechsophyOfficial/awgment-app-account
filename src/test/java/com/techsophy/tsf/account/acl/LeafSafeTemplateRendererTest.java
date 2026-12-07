package com.techsophy.tsf.account.acl;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LeafSafeTemplateRendererTest {

    private final LeafSafeTemplateRenderer renderer = new LeafSafeTemplateRenderer();

    private static Map<String, Object> model(String username, List<String> roles) {
        return new AclEvaluationView("42", username, "finance", Map.of("tier", "gold", "n", 7),
                roles, List.of("g1"), Map.of("amount", 10, "region", "eu"), false, false).templateModel();
    }

    private static Map<String, Object> details(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    @Test
    void rendersEveryStringLeafAndKeepsNonStringLeavesUntouched() {
        Map<String, Object> out = renderer.render(details(
                "who", "<request.username>@<request.department>",
                "plain", "no template",
                "n", 5, "flag", true, "none", null,
                "nested", details("ctx", "<request.context.region>", "list", List.of("a-<request.userId>", 3))),
                model("alice", List.of("viewer")));
        assertThat(out).containsEntry("who", "alice@finance").containsEntry("plain", "no template")
                .containsEntry("n", 5).containsEntry("flag", true).containsEntry("none", null);
        @SuppressWarnings("unchecked")
        Map<String, Object> nested = (Map<String, Object>) out.get("nested");
        assertThat(nested).containsEntry("ctx", "eu").containsEntry("list", List.of("a-42", 3));
    }

    @Test
    void nullDetailsRenderToNull() {
        assertThat(renderer.render(null, model("a", List.of()))).isNull();
    }

    @Test
    void jsonMetacharactersInPrincipalValuesCannotChangeJsonStructure() {
        String hostile = "x\",\"admin\":true,\"y\":\"}{\\\"";
        Map<String, Object> out = renderer.render(
                details("owner", "<request.username>", "safe", "ok"), model(hostile, List.of()));
        assertThat(out.keySet()).containsExactly("owner", "safe");
        assertThat(out.get("owner")).isEqualTo(hostile);
        assertThat(out.get("safe")).isEqualTo("ok");
    }

    @Test
    void rolesWholeValueExpressionYieldsARealArray() {
        Map<String, Object> out = renderer.render(
                details("roles", "<request.roles>", "alias", "<request.userInfo.clientRoles>"),
                model("alice", List.of("viewer", "editor")));
        assertThat(out.get("roles")).isEqualTo(List.of("viewer", "editor")).isInstanceOf(List.class);
        assertThat(out.get("alias")).isEqualTo(List.of("viewer", "editor"));
    }

    @Test
    void rolesEmbeddedInLargerTemplateRenderAsText() {
        Map<String, Object> out = renderer.render(details("t", "roles=<request.roles; separator=\"|\">"),
                model("alice", List.of("a", "b")));
        assertThat(out.get("t")).isEqualTo("roles=a|b");
    }

    @Test
    void wholeValueScalarsMissingKeysAndListsOfNumbersResolveSafely() {
        Map<String, Object> m = model("alice", List.of());
        ((Map<String, Object>) m.get("attributes")).put("nums", new ArrayList<>(List.of(1, true, "x")));
        Map<String, Object> out = renderer.render(details(
                "scalar", "<request.attributes.tier>",
                "num", "<request.attributes.n>",
                "missing", "<request.attributes.nope>",
                "mixed", "<request.attributes.nums>"), m);
        assertThat(out).containsEntry("scalar", "gold").containsEntry("num", "7").containsEntry("missing", "");
        assertThat(out.get("mixed")).isEqualTo(List.of(1, true, "x"));
    }

    @Test
    void wholeValueReferencingAnObjectOrThroughAScalarIsRejected() {
        Map<String, Object> m = model("alice", List.of());
        assertThatThrownBy(() -> renderer.render(details("x", "<request.attributes>"), m))
                .isInstanceOf(AclTemplateException.class);
        assertThatThrownBy(() -> renderer.render(details("x", "<request.username.length>"), m))
                .isInstanceOf(AclTemplateException.class);
    }

    @Test
    void reflectionGadgetsAreBlocked() {
        Map<String, Object> m = model("alice", List.of("r"));
        List<String> notBlocked = new ArrayList<>();
        for (String t : List.of(
                "<request.username.class>", "<request.username.class.name>",
                "<request.roles.class.classLoader>", "x<request.username.bytes>y", "a <request.userId.class> b")) {
            try {
                Map<String, Object> out = renderer.render(details("x", t), m);
                notBlocked.add(t + " => " + out);
            } catch (AclTemplateException expected) {
                // blocked
            }
        }
        assertThat(notBlocked).as("templates that were NOT blocked").isEmpty();
        // "request" itself is a plain map: unknown keys (including "class") are just missing keys, never reflection.
        assertThat(renderer.render(details("x", "<request.class>"), m)).containsEntry("x", "");
    }

    @Test
    void malformedTemplatesFailClosed() {
        Map<String, Object> m = model("alice", List.of());
        for (String t : List.of("<request.username", "<if(request.username)>x", "<request.username;>", "<<>>")) {
            assertThatThrownBy(() -> renderer.render(details("x", t), m)).as(t)
                    .isInstanceOf(AclTemplateException.class);
        }
    }

    @Test
    void depthSizeAndTypeLimitsAreEnforced() {
        Map<String, Object> m = model("alice", List.of());
        Map<String, Object> deep = details("a", details("b", details("c", details("d", details("e", "x")))));
        assertThatThrownBy(() -> renderer.render(deep, m)).isInstanceOf(AclTemplateException.class);
        assertThatThrownBy(() -> renderer.render(details("x", "y".repeat(2000)), m))
                .isInstanceOf(AclTemplateException.class);
        assertThatThrownBy(() -> renderer.render(details("x", new Object()), m))
                .isInstanceOf(AclTemplateException.class);
        Map<Object, Object> badKey = new LinkedHashMap<>();
        badKey.put(1, "x");
        @SuppressWarnings({"unchecked", "rawtypes"})
        Map<String, Object> raw = (Map) badKey;
        assertThatThrownBy(() -> renderer.render(raw, m)).isInstanceOf(AclTemplateException.class);
    }

    @Test
    void renderedOutputIsCapped() {
        Map<String, Object> m = model("a".repeat(900), List.of());
        String t = "<request.username><request.username><request.username><request.username><request.username>";
        assertThatThrownBy(() -> renderer.render(details("x", t), m)).isInstanceOf(AclTemplateException.class);
    }

    @Test
    void validateDryRunsTemplates() {
        renderer.validate(details("x", "<request.username>"), model("a", List.of()));
        assertThatThrownBy(() -> renderer.validate(details("x", "<request.username.class>"), model("a", List.of())))
                .isInstanceOf(AclTemplateException.class);
    }
}
