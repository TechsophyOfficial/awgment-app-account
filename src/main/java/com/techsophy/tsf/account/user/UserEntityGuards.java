package com.techsophy.tsf.account.user;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;

/**
 * Shared defensive domain guards for {@link UserEntity} invariants.
 */
public final class UserEntityGuards {

    private static final String DEFAULT_SYSTEM_USER_MESSAGE =
            "The seeded system user cannot be modified.";

    private UserEntityGuards() {
    }

    public static void assertNotSystemUser(UserEntity user) {
        assertNotSystemUser(user, DEFAULT_SYSTEM_USER_MESSAGE);
    }

    public static void assertNotSystemUser(UserEntity user, String errorMessage) {
        if (user != null && "system".equalsIgnoreCase(user.getUserName())) {
            String message = (errorMessage == null || errorMessage.isBlank())
                    ? DEFAULT_SYSTEM_USER_MESSAGE
                    : errorMessage;
            throw new ApiException(ApiErrorCode.ACCESS_DENIED, message);
        }
    }
}
