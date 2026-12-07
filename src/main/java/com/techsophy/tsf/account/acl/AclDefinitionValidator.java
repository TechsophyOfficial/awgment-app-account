package com.techsophy.tsf.account.acl;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Write-time validation and normalization of an ACL definition ({@code UC-ACL-01/02}): bounded rule lists, matcher
 * operand shape per {@link AclRuleType}, {@code allowedContextKeys} schema, and bounded
 * {@code additionalDetails} (&lt;= 4 KB, depth &lt;= 4) whose templates are compiled and dry-run so an ACL that could
 * only fail at evaluation time is rejected up front.
 */
@Component
public class AclDefinitionValidator {

    static final int MAX_RULES_PER_PERMISSION = 100;
    static final int MAX_DATA_ITEMS = 100;
    static final int MAX_DATA_ITEM_LENGTH = 255;
    static final int MAX_DETAILS_BYTES = 4096;
    static final int MAX_DEPTH = 4;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Validated, normalized ACL definition ready to persist. */
    public record Normalized(
            Map<String, AclContextType> allowedContextKeys,
            List<AclRule> read,
            List<AclRule> update,
            List<AclRule> delete) {
    }

    private final LeafSafeTemplateRenderer renderer;

    public AclDefinitionValidator(LeafSafeTemplateRenderer renderer) {
        this.renderer = renderer;
    }

    public Normalized validate(
            Map<String, AclContextType> allowedContextKeys,
            List<AclRule> read,
            List<AclRule> update,
            List<AclRule> delete) {
        Map<String, AclContextType> keys = normalizeContextKeys(allowedContextKeys);
        Map<String, Object> sample = AclEvaluationView.sample(keys).templateModel();
        return new Normalized(
                keys,
                normalizeRules("read", read, sample),
                normalizeRules("update", update, sample),
                normalizeRules("delete", delete, sample));
    }

    private static Map<String, AclContextType> normalizeContextKeys(Map<String, AclContextType> raw) {
        if (raw == null || raw.isEmpty()) {
            return new LinkedHashMap<>();
        }
        if (raw.size() > AclContextSchemaValidator.MAX_CONTEXT_KEYS) {
            throw invalid("allowedContextKeys must not exceed " + AclContextSchemaValidator.MAX_CONTEXT_KEYS + " keys.");
        }
        Map<String, AclContextType> out = new LinkedHashMap<>();
        for (Map.Entry<String, AclContextType> e : raw.entrySet()) {
            if (e.getKey() == null || !AclContextSchemaValidator.KEY_PATTERN.matcher(e.getKey()).matches()) {
                throw invalid("allowedContextKeys key names must match "
                        + AclContextSchemaValidator.KEY_PATTERN.pattern());
            }
            if (e.getValue() == null) {
                throw invalid("allowedContextKeys type must be STRING, NUMBER or BOOLEAN.");
            }
            out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    private List<AclRule> normalizeRules(String permission, List<AclRule> rules, Map<String, Object> sampleModel) {
        if (rules == null) {
            throw invalid(permission + " must not be null.");
        }
        if (rules.size() > MAX_RULES_PER_PERMISSION) {
            throw invalid(permission + " must not contain more than " + MAX_RULES_PER_PERMISSION + " rules.");
        }
        List<AclRule> out = new ArrayList<>(rules.size());
        for (int i = 0; i < rules.size(); i++) {
            AclRule rule = rules.get(i);
            String where = permission + "[" + i + "]";
            if (rule == null || rule.ruleType() == null) {
                throw invalid(where + " must declare a ruleType.");
            }
            String decision = rule.decision() == null ? "" : rule.decision().trim().toLowerCase(Locale.ROOT);
            if (!"allow".equals(decision) && !"deny".equals(decision)) {
                throw invalid(where + ".decision must be 'allow' or 'deny'.");
            }
            List<String> data = normalizeData(where, rule);
            Map<String, Object> details = normalizeDetails(where, rule.additionalDetails(), sampleModel);
            out.add(new AclRule(decision, rule.ruleType(), data, details));
        }
        return out;
    }

    private static List<String> normalizeData(String where, AclRule rule) {
        boolean needsData = rule.ruleType() == AclRuleType.USERS
                || rule.ruleType() == AclRuleType.GROUPS
                || rule.ruleType() == AclRuleType.ROLES;
        List<String> raw = rule.data();
        if (!needsData) {
            if (raw != null && !raw.isEmpty()) {
                throw invalid(where + ".data must be empty for ruleType " + rule.ruleType() + ".");
            }
            return List.of();
        }
        if (raw == null || raw.isEmpty()) {
            throw invalid(where + ".data must list at least one value for ruleType " + rule.ruleType() + ".");
        }
        if (raw.size() > MAX_DATA_ITEMS) {
            throw invalid(where + ".data must not exceed " + MAX_DATA_ITEMS + " values.");
        }
        Set<String> unique = new LinkedHashSet<>();
        for (String item : raw) {
            if (item == null || item.isBlank() || item.length() > MAX_DATA_ITEM_LENGTH
                    || item.chars().anyMatch(Character::isISOControl)) {
                throw invalid(where + ".data values must be non-blank, <= " + MAX_DATA_ITEM_LENGTH
                        + " characters and free of control characters.");
            }
            unique.add(item.trim());
        }
        return new ArrayList<>(unique);
    }

    private Map<String, Object> normalizeDetails(
            String where, Map<String, Object> details, Map<String, Object> sampleModel) {
        if (details == null) {
            return null;
        }
        requireJsonTree(where + ".additionalDetails", details, 1);
        try {
            if (MAPPER.writeValueAsBytes(details).length > MAX_DETAILS_BYTES) {
                throw invalid(where + ".additionalDetails must not exceed " + MAX_DETAILS_BYTES + " bytes.");
            }
        } catch (JsonProcessingException ex) {
            throw invalid(where + ".additionalDetails is not valid JSON content.");
        }
        try {
            renderer.validate(details, sampleModel);
        } catch (AclTemplateException ex) {
            throw invalid(where + ".additionalDetails contains an invalid template: " + ex.getMessage());
        }
        return new LinkedHashMap<>(details);
    }

    private static void requireJsonTree(String where, Object value, int depth) {
        if (depth > MAX_DEPTH) {
            throw invalid(where + " must not be nested deeper than " + MAX_DEPTH + " levels.");
        }
        if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
            return;
        }
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!(e.getKey() instanceof String key) || key.isBlank() || key.length() > 100) {
                    throw invalid(where + " keys must be non-blank strings of at most 100 characters.");
                }
                requireJsonTree(where, e.getValue(), depth + 1);
            }
            return;
        }
        if (value instanceof List<?> list) {
            for (Object element : list) {
                requireJsonTree(where, element, depth + 1);
            }
            return;
        }
        throw invalid(where + " contains an unsupported value type.");
    }

    private static ApiException invalid(String message) {
        return new ApiException(ApiErrorCode.VALIDATION_FAILED, message);
    }

    /** Exposed for tests: UTF-8 size of a details tree as the validator measures it. */
    static int sizeOf(Map<String, Object> details) throws JsonProcessingException {
        return new String(MAPPER.writeValueAsBytes(details), StandardCharsets.UTF_8).length();
    }
}
