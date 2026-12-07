package com.techsophy.tsf.account.acl;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Allowlisted view of the evaluated principal handed to rule matchers and templates. It is built ONLY from
 * admin/IdP-managed fields ({@code userId}, {@code username}, {@code department}, {@code attributes}), resolved roles and
 * groups, and the validated trusted-service {@code context}. Self-service fields ({@code selfServicePreferences},
 * {@code locale}, {@code timezone}, names, e-mail) and raw JWTs never enter the view.
 *
 * @param serviceAccount true for a verified service account principal (never matches USERS/GROUPS rules)
 * @param systemService  true only for a verified service account holding {@code awgment-system-service}
 */
public record AclEvaluationView(
        String userId,
        String username,
        String department,
        Map<String, Object> attributes,
        List<String> roles,
        List<String> groups,
        Map<String, Object> context,
        boolean serviceAccount,
        boolean systemService
) {

    public AclEvaluationView {
        attributes = attributes == null ? Map.of() : new LinkedHashMap<>(attributes);
        roles = roles == null ? List.of() : List.copyOf(roles);
        groups = groups == null ? List.of() : List.copyOf(groups);
        context = context == null ? Map.of() : new LinkedHashMap<>(context);
    }

    /**
     * Template model exposed to StringTemplate as {@code request}. Only maps, lists, strings, numbers and booleans are
     * reachable. Roles are a first-class list ({@code request.roles}); {@code request.userInfo.clientRoles} is kept as
     * a v1-compatible alias.
     */
    public Map<String, Object> templateModel() {
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("userId", userId);
        model.put("username", username);
        model.put("department", department);
        model.put("attributes", attributes);
        model.put("roles", new ArrayList<>(roles));
        model.put("groups", new ArrayList<>(groups));
        model.put("context", context);
        Map<String, Object> userInfo = new LinkedHashMap<>();
        userInfo.put("clientRoles", new ArrayList<>(roles));
        userInfo.put("groups", new ArrayList<>(groups));
        model.put("userInfo", userInfo);
        return model;
    }

    /** Representative view used to dry-run templates at ACL write time. */
    public static AclEvaluationView sample(Map<String, AclContextType> allowedContextKeys) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (allowedContextKeys != null) {
            allowedContextKeys.forEach((k, t) -> ctx.put(k, switch (t) {
                case STRING -> "sample";
                case NUMBER -> 1;
                case BOOLEAN -> Boolean.TRUE;
            }));
        }
        return new AclEvaluationView("1", "sample", "sample", Map.of(), List.of("sample"), List.of("sample"),
                ctx, false, false);
    }
}
