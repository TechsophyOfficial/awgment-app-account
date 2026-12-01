package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;

import java.util.regex.Pattern;

/**
 * Shared validation helpers for Phase 3 IdP and allowlist APIs.
 */
final class IdpCallerResolver {

    static final int MAX_PAGE_SIZE = 100;
    private static final Pattern IDP_ALIAS_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9._-]{1,99}$");

    private IdpCallerResolver() {
    }

    static String validateIdpAlias(String rawAlias) {
        if (rawAlias == null || rawAlias.isBlank() || !IDP_ALIAS_PATTERN.matcher(rawAlias).matches()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "idpAlias must be 2 to 100 lowercase alphanumeric, dot, underscore, or hyphen characters."
            );
        }
        return rawAlias;
    }

    static void validatePagination(int page, int size) {
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }
    }

    static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
                return true;
            }
        }
        return false;
    }
}
