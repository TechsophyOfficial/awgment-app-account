package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AclContextSchemaValidatorTest {

    private final AclContextSchemaValidator validator = new AclContextSchemaValidator();
    private final Map<String, AclContextType> schema = Map.of(
            "region", AclContextType.STRING, "amount", AclContextType.NUMBER, "vip", AclContextType.BOOLEAN);

    private void assertUntrusted(Map<String, Object> ctx, boolean trusted) {
        assertThatThrownBy(() -> validator.validate(ctx, schema, trusted))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.UNTRUSTED_ACL_CONTEXT));
    }

    @Test
    void absentOrEmptyContextIsAlwaysAcceptedEvenForUntrustedCallers() {
        assertThat(validator.validate(null, schema, false)).isEmpty();
        assertThat(validator.validate(Map.of(), schema, false)).isEmpty();
    }

    @Test
    void untrustedCallerSendingAnyContextIsRejected() {
        assertUntrusted(Map.of("region", "eu"), false);
    }

    @Test
    void trustedCallerWithValidTypedContextIsAccepted() {
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("region", "eu");
        ctx.put("amount", 12.5);
        ctx.put("vip", true);
        assertThat(validator.validate(ctx, schema, true)).containsExactlyInAnyOrderEntriesOf(ctx);
    }

    @Test
    void unknownKeysWrongTypesAndBadNamesAreRejected() {
        assertUntrusted(Map.of("other", "x"), true);
        assertUntrusted(Map.of("region", 5), true);
        assertUntrusted(Map.of("amount", "5"), true);
        assertUntrusted(Map.of("vip", "true"), true);
        assertUntrusted(Map.of("amount", Double.NaN), true);
        assertUntrusted(Map.of("amount", Double.POSITIVE_INFINITY), true);
        assertUntrusted(Map.of("region", "x".repeat(1025)), true);
        assertUntrusted(Map.of("bad key!", "x"), true);
        assertUntrusted(Map.of("1abc", "x"), true);
        Map<String, Object> nullValue = new HashMap<>();
        nullValue.put("region", null);
        assertUntrusted(nullValue, true);
    }

    @Test
    void keyWithoutAnyDeclaredSchemaIsRejected() {
        assertThatThrownBy(() -> validator.validate(Map.of("region", "eu"), null, true))
                .isInstanceOf(ApiException.class);
    }

    @Test
    void tooManyKeysAreRejected() {
        Map<String, Object> ctx = new HashMap<>();
        for (int i = 0; i < 51; i++) {
            ctx.put("k" + i, "v");
        }
        assertUntrusted(ctx, true);
    }
}
