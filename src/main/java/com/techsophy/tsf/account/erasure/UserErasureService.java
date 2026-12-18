package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserEntityGuards;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserService;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Right to erasure (DPDPA / GDPR), admin-initiated. A request first disables the user (so they can no longer sign
 * in), then waits out the cooling-off period during which it can be cancelled. The {@link UserErasureWorker} runs
 * the erasure once the period is over.
 */
@Service
public class UserErasureService {

    static final Duration MAX_COOLING_OFF = Duration.ofDays(365);

    private final UserService userService;
    private final UserRepository userRepository;
    private final UserErasurePersistenceService persistence;
    private final Duration coolingOff;

    public UserErasureService(
            UserService userService,
            UserRepository userRepository,
            UserErasurePersistenceService persistence,
            @Value("${awgment.erasure.cooling-off:P30D}") Duration coolingOff) {
        if (coolingOff == null || coolingOff.isNegative() || coolingOff.compareTo(MAX_COOLING_OFF) > 0) {
            throw new IllegalArgumentException("awgment.erasure.cooling-off must be between 0 and 365 days");
        }
        this.userService = userService;
        this.userRepository = userRepository;
        this.persistence = persistence;
        this.coolingOff = coolingOff;
    }

    /** Disables the user and schedules the erasure. Returns the new request. */
    public ErasureRequestResponse requestErasure(Long userId, CallerPrincipal caller) {
        UserEntity user = userRepository.findById(userId)
                .filter(u -> u.getStatus() != UserStatus.ERASED)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND, "User '" + userId + "' was not found."));
        UserEntityGuards.assertNotSystemUser(user, "The seeded system user cannot be erased.");
        if (persistence.hasOpenRequest(userId)) {
            throw new ApiException(ApiErrorCode.DUPLICATE_RESOURCE,
                    "An erasure request is already open for user '" + userId + "'.");
        }
        // Reuses the deactivation guards (no self action, no higher-tier target) and revokes access straight away.
        userService.deactivateUser(userId, caller);
        return ErasureRequestResponse.from(persistence.createRequestTx(userId, caller.subject(), coolingOff));
    }

    /** Cancels a request during its cooling-off period. The user stays DISABLED until an admin reactivates them. */
    public ErasureRequestResponse cancelErasure(Long userId, CallerPrincipal caller) {
        return ErasureRequestResponse.from(persistence.cancelTx(userId, caller.subject()));
    }

    public ErasureRequestResponse getErasure(Long userId) {
        return ErasureRequestResponse.from(persistence.latestRequest(userId));
    }
}
