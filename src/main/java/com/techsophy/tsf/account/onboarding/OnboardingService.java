package com.techsophy.tsf.account.onboarding;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.idp.DomainAllowlistEntity;
import com.techsophy.tsf.account.idp.DomainAllowlistRepository;
import com.techsophy.tsf.account.idp.IdpVerificationResult;
import com.techsophy.tsf.account.idp.TrustedIdpEvaluator;
import com.techsophy.tsf.account.onboarding.dto.OnboardingSessionResponse;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.SingleUserReconcileCoordinator;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import lombok.extern.slf4j.Slf4j;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.ConcurrencyFailureException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Orchestrates dedicated JIT user onboarding and session bootstrap ({@code UC-AUTH-02}).
 * Evaluates verified external IdP trust, binds pre-staged accounts or auto-approved domains,
 * quarantines unverified/untrusted signups into {@code PENDING_APPROVAL}, and executes
 * synchronous-first lease-serialized Keycloak convergence outside database transactions.
 */
@Slf4j
@Service
public class OnboardingService {

    private static final int MAX_SUB_LENGTH = 64;
    private static final int MAX_EMAIL_LENGTH = 255;
    private static final int MAX_USERNAME_BASE_LENGTH = 80;
    private static final int RETRY_AFTER_SECONDS = 5;
    private static final int PENDING_DISPATCH_ITERATIONS = 3;
    private static final int ONBOARDING_LOCK_STRIPES = 64;
    private static final int MAX_CONCURRENCY_RETRIES = 3;
    private static final int MAX_SEQUENTIAL_USERNAME_PROBES = 5;
    private static final int MAX_USERNAME_COLLISION_RETRIES = 3;
    private static final int RANDOM_USERNAME_SUFFIX_LENGTH = 8;
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+$"
    );
    private static final Pattern BCP47_LOCALE_PATTERN = Pattern.compile("^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$");

    private final UserRepository userRepository;
    private final DomainAllowlistRepository domainAllowlistRepository;
    private final TrustedIdpEvaluator trustedIdpEvaluator;
    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final OnboardingPersistenceService persistenceService;
    private final OutboxService outboxService;
    private final SingleUserReconcileCoordinator singleUserReconcileCoordinator;
    private final Object[] onboardingLocks = createLockStripes();

    public OnboardingService(
            UserRepository userRepository,
            DomainAllowlistRepository domainAllowlistRepository,
            TrustedIdpEvaluator trustedIdpEvaluator,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            OnboardingPersistenceService persistenceService,
            OutboxService outboxService,
            SingleUserReconcileCoordinator singleUserReconcileCoordinator) {
        this.userRepository = userRepository;
        this.domainAllowlistRepository = domainAllowlistRepository;
        this.trustedIdpEvaluator = trustedIdpEvaluator;
        this.serviceAccountDetector = serviceAccountDetector;
        this.persistenceService = persistenceService;
        this.outboxService = outboxService;
        this.singleUserReconcileCoordinator = singleUserReconcileCoordinator;
    }

    public OnboardingOutcome bootstrapSession(Jwt jwt, String tenantRealm) {
        if (jwt == null) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Bearer JWT authentication is required for onboarding.");
        }
        if (serviceAccountDetector.isVerifiedServiceAccount(jwt)) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Service accounts cannot perform human interactive onboarding."
            );
        }

        String sub = trimToNull(jwt.getSubject());
        if (sub == null) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        if (sub.length() > MAX_SUB_LENGTH) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Subject claim exceeds maximum allowed length.");
        }

        String normalizedEmail = normalizeAndValidateEmail(jwt.getClaimAsString("email"));
        String emailDomain = normalizedEmail.substring(normalizedEmail.lastIndexOf('@') + 1);
        String firstName = truncateToNull(jwt.getClaimAsString("given_name"), 100);
        String lastName = truncateToNull(jwt.getClaimAsString("family_name"), 100);
        String department = truncateToNull(jwt.getClaimAsString("department"), 150);
        String locale = normalizeLocale(jwt.getClaimAsString("locale"));
        String preferredUsername = jwt.getClaimAsString("preferred_username");

        IdpVerificationResult idpEval = trustedIdpEvaluator.evaluate(jwt);

        UserEntity resolvedUser;
        synchronized (onboardingLockFor(tenantRealm, sub)) {
            resolvedUser = resolveOrStageUser(
                    jwt,
                    sub,
                    normalizedEmail,
                    emailDomain,
                    firstName,
                    lastName,
                    department,
                    locale,
                    preferredUsername,
                    idpEval
            );
        }

        return convergeAndRespond(resolvedUser, jwt, tenantRealm);
    }

    private UserEntity resolveOrStageUser(
            Jwt jwt,
            String sub,
            String normalizedEmail,
            String emailDomain,
            String firstName,
            String lastName,
            String department,
            String locale,
            String preferredUsername,
            IdpVerificationResult idpEval) {
        // Path A: Returning user matched by immutable keycloak_sub
        Optional<UserEntity> existingBySub = userRepository.findByKeycloakSub(sub);
        if (existingBySub.isPresent()) {
            return handleReturningUser(existingBySub.get(), jwt, normalizedEmail, firstName, lastName, department, idpEval);
        }

        // Path B: Pre-staged EXTERNAL_IDP binding (requires verified external IdP)
        if (idpEval.verifiedExternalIdp()) {
            Optional<UserEntity> bound = tryBindPreStagedExternalUser(
                    jwt, sub, normalizedEmail, idpEval.idpAlias(), firstName, lastName, department);
            if (bound.isPresent()) {
                return bound.get();
            }
        }

        // Path C: First-time unstaged user
        if (idpEval.verifiedExternalIdp()) {
            Optional<DomainAllowlistEntity> allowlist = domainAllowlistRepository
                    .findByDomainNameAndIdpAlias(emailDomain, idpEval.idpAlias());
            if (allowlist.isPresent() && allowlist.get().isAutoApprove()) {
                return provisionAutoApprovedUser(
                        jwt,
                        sub,
                        normalizedEmail,
                        emailDomain,
                        firstName,
                        lastName,
                        department,
                        locale,
                        preferredUsername,
                        idpEval.idpAlias(),
                        allowlist.get()
                );
            }
        }

        return stagePendingApprovalUser(
                jwt,
                sub,
                normalizedEmail,
                firstName,
                lastName,
                department,
                locale,
                preferredUsername,
                idpEval
        );
    }

    private UserEntity handleReturningUser(
            UserEntity existing,
            Jwt jwt,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department,
            IdpVerificationResult idpEval) {
        UserEntity current = existing;
        for (int attempt = 1; attempt <= MAX_CONCURRENCY_RETRIES; attempt++) {
            trustedIdpEvaluator.assertReturningUserAdmitted(current, jwt);
            assertReturningStatusAllowed(current);
            if (current.getIdentitySource() != IdentitySource.EXTERNAL_IDP || !idpEval.verifiedExternalIdp()) {
                return current;
            }
            try {
                return persistenceService.refreshExternalClaimsTx(
                        current.getId(),
                        current.getKeycloakSub(),
                        normalizedEmail,
                        firstName,
                        lastName,
                        department
                );
            } catch (ConcurrencyFailureException ex) {
                if (attempt == MAX_CONCURRENCY_RETRIES) {
                    throw ex;
                }
                current = userRepository.findById(current.getId()).orElse(current);
            }
        }
        return current;
    }

    private static void assertReturningStatusAllowed(UserEntity user) {
        if (user.getStatus() == UserStatus.REJECTED) {
            throw new ApiException(ApiErrorCode.ACCESS_REJECTED, "User account access has been rejected.");
        }
        if (user.getStatus() == UserStatus.DISABLED) {
            throw new ApiException(ApiErrorCode.ACCESS_DISABLED, "User account is disabled.");
        }
    }

    private Optional<UserEntity> tryBindPreStagedExternalUser(
            Jwt jwt,
            String sub,
            String normalizedEmail,
            String idpAlias,
            String firstName,
            String lastName,
            String department) {
        for (int attempt = 1; attempt <= MAX_CONCURRENCY_RETRIES; attempt++) {
            try {
                return persistenceService.bindPreStagedExternalUserTx(
                        sub, normalizedEmail, idpAlias, firstName, lastName, department);
            } catch (ConcurrencyFailureException ex) {
                Optional<UserEntity> concurrent = userRepository.findByKeycloakSub(sub);
                if (concurrent.isPresent()) {
                    trustedIdpEvaluator.assertReturningUserAdmitted(concurrent.get(), jwt);
                    return concurrent;
                }
                if (userRepository.findPreStagedExternalUser(normalizedEmail, idpAlias).isEmpty()) {
                    if (userRepository.existsActiveOrDisabledByEmail(normalizedEmail)) {
                        throw new ApiException(
                                ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                                "An active or disabled user already claims this email address."
                        );
                    }
                    return Optional.empty();
                }
                if (attempt == MAX_CONCURRENCY_RETRIES) {
                    throw ex;
                }
            } catch (DataIntegrityViolationException ex) {
                Optional<UserEntity> concurrent = userRepository.findByKeycloakSub(sub);
                if (concurrent.isPresent()) {
                    trustedIdpEvaluator.assertReturningUserAdmitted(concurrent.get(), jwt);
                    return concurrent;
                }
                if (userRepository.existsActiveOrDisabledByEmail(normalizedEmail)) {
                    throw new ApiException(
                            ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                            "An active or disabled user already claims this email address."
                    );
                }
                throw ex;
            }
        }
        return Optional.empty();
    }

    private UserEntity provisionAutoApprovedUser(
            Jwt jwt,
            String sub,
            String normalizedEmail,
            String emailDomain,
            String firstName,
            String lastName,
            String department,
            String locale,
            String preferredUsername,
            String idpAlias,
            DomainAllowlistEntity allowlist) {
        if (userRepository.existsActiveOrDisabledByEmail(normalizedEmail)) {
            throw new ApiException(
                    ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                    "An active or disabled user already claims this email address."
            );
        }
        for (int attempt = 1; attempt <= MAX_USERNAME_COLLISION_RETRIES; attempt++) {
            String userName = deriveUniqueActiveUserName(preferredUsername, normalizedEmail, attempt > 1);
            try {
                return persistenceService.createAutoApprovedUserTx(
                        sub,
                        userName,
                        normalizedEmail,
                        firstName,
                        lastName,
                        department,
                        locale,
                        idpAlias,
                        allowlist.getDefaultRoles(),
                        emailDomain
                );
            } catch (DataIntegrityViolationException ex) {
                Optional<UserEntity> concurrent = userRepository.findByKeycloakSub(sub);
                if (concurrent.isPresent()) {
                    trustedIdpEvaluator.assertReturningUserAdmitted(concurrent.get(), jwt);
                    return concurrent.get();
                }
                if (userRepository.existsActiveOrDisabledByEmail(normalizedEmail)) {
                    throw new ApiException(
                            ApiErrorCode.EMAIL_ALREADY_CLAIMED,
                            "An active or disabled user already claims this email address."
                    );
                }
                if (attempt < MAX_USERNAME_COLLISION_RETRIES && isUserNameConstraintViolation(ex)) {
                    continue;
                }
                throw ex;
            }
        }
        throw new ApiException(ApiErrorCode.DUPLICATE_RESOURCE, "Unable to allocate a unique username.");
    }

    private UserEntity stagePendingApprovalUser(
            Jwt jwt,
            String sub,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department,
            String locale,
            String preferredUsername,
            IdpVerificationResult idpEval) {
        IdentitySource identitySource = idpEval.idpAlias() != null
                ? IdentitySource.EXTERNAL_IDP
                : IdentitySource.KEYCLOAK_LOCAL;
        for (int attempt = 1; attempt <= MAX_USERNAME_COLLISION_RETRIES; attempt++) {
            String userName = deriveUniqueActiveUserName(preferredUsername, normalizedEmail, attempt > 1);
            try {
                return persistenceService.createPendingUserTx(
                        sub,
                        userName,
                        normalizedEmail,
                        firstName,
                        lastName,
                        department,
                        locale,
                        identitySource,
                        idpEval.idpAlias(),
                        idpEval.emailVerified(),
                        idpEval.verifiedExternalIdp(),
                        idpEval.failureReason()
                );
            } catch (DataIntegrityViolationException ex) {
                Optional<UserEntity> concurrent = userRepository.findByKeycloakSub(sub);
                if (concurrent.isPresent()) {
                    trustedIdpEvaluator.assertReturningUserAdmitted(concurrent.get(), jwt);
                    return concurrent.get();
                }
                if (attempt < MAX_USERNAME_COLLISION_RETRIES && isUserNameConstraintViolation(ex)) {
                    continue;
                }
                throw ex;
            }
        }
        throw new ApiException(ApiErrorCode.DUPLICATE_RESOURCE, "Unable to allocate a unique username.");
    }

    private OnboardingOutcome convergeAndRespond(UserEntity user, Jwt jwt, String tenantRealm) {
        UserStatus status = user.getStatus();
        if (status == UserStatus.PENDING_APPROVAL) {
            if (user.getSyncStatus() != SyncStatus.SYNCED) {
                dispatchOutboxSafely(tenantRealm, PENDING_DISPATCH_ITERATIONS);
            }
            throw new ApiException(
                    ApiErrorCode.ACCESS_PENDING_APPROVAL,
                    "User account is pending administrator approval."
            );
        }
        if (status == UserStatus.REJECTED) {
            throw new ApiException(
                    ApiErrorCode.ACCESS_REJECTED,
                    "User account access has been rejected."
            );
        }
        if (status == UserStatus.DISABLED) {
            throw new ApiException(
                    ApiErrorCode.ACCESS_DISABLED,
                    "User account is disabled."
            );
        }

        if (user.getSyncStatus() != SyncStatus.SYNCED && user.getSyncStatus() != SyncStatus.SYNC_FAILED) {
            singleUserReconcileCoordinator.reconcileSingleUserOrDeferAsync(user, tenantRealm, false);
        }

        UserEntity latest = userRepository.findById(user.getId()).orElse(user);
        if (latest.getSyncStatus() == SyncStatus.SYNCED) {
            boolean tokenRefreshRequired = !"ACTIVE".equals(trimToNull(jwt.getClaimAsString("awgment_status")));
            return new OnboardingOutcome(
                    true,
                    new OnboardingSessionResponse(
                            latest.getId(),
                            UserStatus.ACTIVE,
                            SyncStatus.SYNCED,
                            tokenRefreshRequired,
                            null
                    )
            );
        }
        if (latest.getSyncStatus() == SyncStatus.SYNC_FAILED) {
            return new OnboardingOutcome(
                    false,
                    new OnboardingSessionResponse(
                            latest.getId(),
                            UserStatus.ACTIVE,
                            SyncStatus.SYNC_FAILED,
                            false,
                            null
                    )
            );
        }
        return new OnboardingOutcome(
                false,
                new OnboardingSessionResponse(
                        latest.getId(),
                        UserStatus.ACTIVE,
                        SyncStatus.PENDING_SYNC,
                        false,
                        RETRY_AFTER_SECONDS
                )
        );
    }

    private void dispatchOutboxSafely(String tenantRealm, int maxIterations) {
        if (tenantRealm == null || tenantRealm.isBlank() || "public".equals(tenantRealm)) {
            return;
        }
        try {
            outboxService.dispatchPendingBatchAsync(tenantRealm, maxIterations);
        } catch (RuntimeException ex) {
            log.warn("Post-commit async onboarding outbox dispatch deferred for tenant '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(tenantRealm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
        }
    }

    private String deriveUniqueActiveUserName(
            String preferredUsername, String normalizedEmail, boolean forceUniqueSuffix) {
        String base = sanitizeUserNameCandidate(preferredUsername);
        if (base == null) {
            String localPart = normalizedEmail.substring(0, normalizedEmail.indexOf('@'));
            base = sanitizeUserNameCandidate(localPart);
        }
        if (base == null) {
            String rawLocal = normalizedEmail.substring(0, normalizedEmail.indexOf('@'))
                    .toLowerCase(Locale.ROOT)
                    .replaceAll("[^a-z0-9._-]", "");
            base = "usr." + (rawLocal.isEmpty() ? "user" : rawLocal);
        }
        if (base.length() > MAX_USERNAME_BASE_LENGTH) {
            base = base.substring(0, MAX_USERNAME_BASE_LENGTH);
        }

        if (!forceUniqueSuffix) {
            if (!userRepository.existsByUserNameIgnoreCase(base)) {
                return base;
            }
            for (int suffix = 2; suffix <= MAX_SEQUENTIAL_USERNAME_PROBES; suffix++) {
                String candidate = base + "-" + suffix;
                if (!userRepository.existsByUserNameIgnoreCase(candidate)) {
                    return candidate;
                }
            }
        }

        for (int attempt = 0; attempt < MAX_USERNAME_COLLISION_RETRIES; attempt++) {
            String token = UUID.randomUUID().toString().replace("-", "").substring(0, RANDOM_USERNAME_SUFFIX_LENGTH);
            String candidate = base + "-" + token;
            if (!userRepository.existsByUserNameIgnoreCase(candidate)) {
                return candidate;
            }
        }
        return base + "-" + UUID.randomUUID().toString().replace("-", "").substring(0, RANDOM_USERNAME_SUFFIX_LENGTH);
    }

    private static boolean isUserNameConstraintViolation(DataIntegrityViolationException ex) {
        Throwable cursor = ex;
        while (cursor != null) {
            if (cursor instanceof ConstraintViolationException hce && hce.getConstraintName() != null) {
                String lower = hce.getConstraintName().toLowerCase(Locale.ROOT);
                if (lower.contains("uq_tp_user_active_user_name") || lower.contains("user_name")) {
                    return true;
                }
            }
            if (cursor.getMessage() != null) {
                String lowerMsg = cursor.getMessage().toLowerCase(Locale.ROOT);
                if (lowerMsg.contains("uq_tp_user_active_user_name")) {
                    return true;
                }
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static String sanitizeUserNameCandidate(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String sanitized = raw.trim()
                .toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9._@-]", "");
        if (sanitized.length() < 3
                || "system".equals(sanitized)
                || sanitized.startsWith("service-account")) {
            return null;
        }
        return sanitized;
    }

    private static String normalizeAndValidateEmail(String rawEmail) {
        if (rawEmail == null || rawEmail.isBlank()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "A valid email claim is required for onboarding.");
        }
        String trimmed = rawEmail.trim();
        if (trimmed.length() > MAX_EMAIL_LENGTH
                || containsWhitespaceOrControl(trimmed)
                || !EMAIL_PATTERN.matcher(trimmed).matches()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "A valid email claim is required for onboarding.");
        }
        String normalized = trimmed.toLowerCase(Locale.ROOT);
        int atIndex = normalized.lastIndexOf('@');
        String domain = normalized.substring(atIndex + 1);
        if (domain.contains("..") || domain.startsWith(".") || domain.endsWith(".")) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "A valid email claim is required for onboarding.");
        }
        return normalized;
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeLocale(String rawLocale) {
        if (rawLocale == null || rawLocale.isBlank()) {
            return "en";
        }
        String trimmed = rawLocale.trim();
        if (trimmed.length() <= 35 && BCP47_LOCALE_PATTERN.matcher(trimmed).matches()) {
            return trimmed;
        }
        return "en";
    }

    private static String truncateToNull(String value, int maxLength) {
        String trimmed = trimToNull(value);
        if (trimmed == null) {
            return null;
        }
        return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private Object onboardingLockFor(String tenantRealm, String sub) {
        int index = Math.floorMod(Objects.hash(tenantRealm, sub), onboardingLocks.length);
        return onboardingLocks[index];
    }

    private static Object[] createLockStripes() {
        Object[] locks = new Object[ONBOARDING_LOCK_STRIPES];
        for (int i = 0; i < locks.length; i++) {
            locks[i] = new Object();
        }
        return locks;
    }

    public record OnboardingOutcome(boolean synced, OnboardingSessionResponse response) {
    }
}
