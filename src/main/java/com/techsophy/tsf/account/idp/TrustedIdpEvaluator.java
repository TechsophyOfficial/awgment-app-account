package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Objects;

/**
 * Evaluates unforgeable Keycloak session-note IdP claims against tenant {@code tp_trusted_idp} pins
 * for JIT onboarding (UC-AUTH-02) and returning user fail-closed admission (UC-AUTH-03).
 */
@Component
public class TrustedIdpEvaluator {

    private static final String CLAIM_IDENTITY_PROVIDER = "identity_provider";
    private static final String CLAIM_EMAIL_VERIFIED = "email_verified";
    private static final String DEFAULT_TENANT_CLAIM = "idp_tenant_id";

    private final TrustedIdpRepository trustedIdpRepository;

    public TrustedIdpEvaluator(TrustedIdpRepository trustedIdpRepository) {
        this.trustedIdpRepository = Objects.requireNonNull(
                trustedIdpRepository, "trustedIdpRepository must not be null");
    }

    /**
     * Evaluates whether the supplied JWT represents a verified external IdP assertion pinned in {@code tp_trusted_idp}.
     */
    public IdpVerificationResult evaluate(Jwt jwt) {
        Objects.requireNonNull(jwt, "jwt must not be null");
        String idpAlias = trimmedClaim(jwt, CLAIM_IDENTITY_PROVIDER);
        boolean emailVerified = Boolean.TRUE.equals(jwt.getClaim(CLAIM_EMAIL_VERIFIED));
        if (idpAlias == null) {
            return new IdpVerificationResult(
                    null, emailVerified, false, false, false, false, "NO_EXTERNAL_IDP_CLAIM");
        }

        TrustedIdpEntity trustedIdp = trustedIdpRepository.findByIdpAlias(idpAlias).orElse(null);
        if (trustedIdp == null) {
            return new IdpVerificationResult(
                    idpAlias, emailVerified, false, false, false, false, "TRUSTED_IDP_NOT_CONFIGURED");
        }

        boolean enabled = trustedIdp.isEnabled();
        boolean tenantMatched = matchesExternalTenantPin(trustedIdp, jwt);
        boolean verifiedExternalIdp = emailVerified && enabled && tenantMatched;

        String failureReason = null;
        if (!enabled) {
            failureReason = "TRUSTED_IDP_DISABLED";
        } else if (!tenantMatched) {
            failureReason = "EXTERNAL_TENANT_MISMATCH";
        } else if (!emailVerified) {
            failureReason = "EMAIL_NOT_VERIFIED";
        }

        return new IdpVerificationResult(
                idpAlias,
                emailVerified,
                true,
                enabled,
                tenantMatched,
                verifiedExternalIdp,
                failureReason
        );
    }

    /**
     * Enforces identity-source binding and live {@code tp_trusted_idp} trust for returning users (UC-AUTH-03).
     */
    public void assertReturningUserAdmitted(UserEntity user, Jwt jwt) {
        Objects.requireNonNull(user, "user must not be null");
        Objects.requireNonNull(jwt, "jwt must not be null");

        String tokenIdp = trimmedClaim(jwt, CLAIM_IDENTITY_PROVIDER);
        if (user.getIdentitySource() == IdentitySource.EXTERNAL_IDP) {
            String userIdpAlias = trimToNull(user.getIdpAlias());
            if (tokenIdp == null || userIdpAlias == null || !userIdpAlias.equals(tokenIdp)) {
                throw new ApiException(
                        ApiErrorCode.IDENTITY_SOURCE_MISMATCH,
                        "Authenticated identity provider does not match the external IdP bound to this account."
                );
            }
            TrustedIdpEntity trustedIdp = trustedIdpRepository.findByIdpAlias(userIdpAlias)
                    .orElseThrow(() -> new ApiException(
                            ApiErrorCode.IDP_TRUST_REVOKED,
                            "Trusted identity provider '" + ProblemDetailFactory.sanitizeForLog(userIdpAlias)
                                    + "' is no longer configured."
                    ));
            if (!trustedIdp.isEnabled()) {
                throw new ApiException(
                        ApiErrorCode.IDP_TRUST_REVOKED,
                        "Trusted identity provider '" + ProblemDetailFactory.sanitizeForLog(userIdpAlias)
                                + "' is disabled."
                );
            }
            if (!matchesExternalTenantPin(trustedIdp, jwt)) {
                throw new ApiException(
                        ApiErrorCode.IDP_TRUST_REVOKED,
                        "External identity provider tenant claim does not match the configured tenant pin."
                );
            }
            return;
        }

        if (tokenIdp != null) {
            throw new ApiException(
                    ApiErrorCode.IDENTITY_SOURCE_MISMATCH,
                    "Local account cannot be accessed via external identity provider '"
                            + ProblemDetailFactory.sanitizeForLog(tokenIdp) + "'."
            );
        }
    }

    private static boolean matchesExternalTenantPin(TrustedIdpEntity trustedIdp, Jwt jwt) {
        String expectedTenantId = trimToNull(trustedIdp.getExternalTenantId());
        if (expectedTenantId == null) {
            // Fail closed: without a tenant pin a multi-tenant IdP (and Keycloak trustEmail=true) would let any
            // outside directory assert a victim's email ("nOAuth"). An unpinned IdP is never considered verified.
            return false;
        }
        String claimName = trimToNull(trustedIdp.getTenantClaimName());
        if (claimName == null) {
            claimName = DEFAULT_TENANT_CLAIM;
        }
        String actualTenantId = trimmedClaim(jwt, claimName);
        return expectedTenantId.equals(actualTenantId);
    }

    private static String trimmedClaim(Jwt jwt, String claimName) {
        Object raw = jwt.getClaim(claimName);
        if (raw instanceof String str) {
            String trimmed = str.trim();
            return trimmed.isEmpty() ? null : trimmed;
        }
        return null;
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
