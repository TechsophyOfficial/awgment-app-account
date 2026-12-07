package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Validates the trusted-service {@code context} supplied to ACL evaluation. Context is a trust boundary: only a
 * verified service account holding the required authority may send it, and every key must be declared in the ACL's
 * {@code allowedContextKeys} with a matching primitive type. Anything else is {@code 400 UNTRUSTED_ACL_CONTEXT}.
 */
@Component
public class AclContextSchemaValidator {

    static final int MAX_CONTEXT_KEYS = 50;
    static final int MAX_STRING_LENGTH = 1024;
    static final Pattern KEY_PATTERN = Pattern.compile("^[A-Za-z][A-Za-z0-9_]{0,63}$");

    public Map<String, Object> validate(
            Map<String, Object> context,
            Map<String, AclContextType> allowedKeys,
            boolean callerMaySendContext) {
        if (context == null || context.isEmpty()) {
            return Map.of();
        }
        if (!callerMaySendContext) {
            throw untrusted("Only a verified service account with the required ACL context authority may send context.");
        }
        if (context.size() > MAX_CONTEXT_KEYS) {
            throw untrusted("context must not contain more than " + MAX_CONTEXT_KEYS + " keys.");
        }
        Map<String, AclContextType> allowed = allowedKeys == null ? Map.of() : allowedKeys;
        Map<String, Object> validated = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : context.entrySet()) {
            String key = entry.getKey();
            if (key == null || !KEY_PATTERN.matcher(key).matches()) {
                throw untrusted("context contains an invalid key name.");
            }
            AclContextType type = allowed.get(key);
            if (type == null) {
                throw untrusted("context key '" + ProblemDetailFactory.sanitizeForLog(key)
                        + "' is not declared in this ACL's allowedContextKeys.");
            }
            validated.put(key, requireType(key, type, entry.getValue()));
        }
        return Collections.unmodifiableMap(validated);
    }

    private static Object requireType(String key, AclContextType type, Object value) {
        boolean ok = switch (type) {
            case STRING -> value instanceof String s && s.length() <= MAX_STRING_LENGTH;
            case NUMBER -> value instanceof Number n && isFinite(n);
            case BOOLEAN -> value instanceof Boolean;
        };
        if (!ok) {
            throw untrusted("context key '" + ProblemDetailFactory.sanitizeForLog(key)
                    + "' must be a " + type + " value (strings max " + MAX_STRING_LENGTH + " characters).");
        }
        return value;
    }

    private static boolean isFinite(Number n) {
        double d = n.doubleValue();
        return !Double.isNaN(d) && !Double.isInfinite(d);
    }

    private static ApiException untrusted(String message) {
        return new ApiException(ApiErrorCode.UNTRUSTED_ACL_CONTEXT, message);
    }
}
