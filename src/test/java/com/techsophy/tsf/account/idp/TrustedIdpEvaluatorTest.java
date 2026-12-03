package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class TrustedIdpEvaluatorTest {

    private TrustedIdpRepository trustedIdpRepository;
    private TrustedIdpEvaluator evaluator;

    @BeforeEach
    void setUp() {
        trustedIdpRepository = mock(TrustedIdpRepository.class);
        evaluator = new TrustedIdpEvaluator(trustedIdpRepository);
    }

    @Test
    void evaluateShouldRejectMissingBlankOrNonStringIdentityProviderWithoutQueryingRepository() {
        Jwt noIdp = jwtBuilder().claim("email_verified", true).build();
        IdpVerificationResult r1 = evaluator.evaluate(noIdp);
        assertThat(r1.idpAlias()).isNull();
        assertThat(r1.emailVerified()).isTrue();
        assertThat(r1.trustedIdpConfigured()).isFalse();
        assertThat(r1.trustedIdpEnabled()).isFalse();
        assertThat(r1.externalTenantMatched()).isFalse();
        assertThat(r1.verifiedExternalIdp()).isFalse();

        Jwt blankIdp = jwtBuilder()
                .claim("identity_provider", "   ")
                .claim("email_verified", true)
                .build();
        assertThat(evaluator.evaluate(blankIdp).verifiedExternalIdp()).isFalse();

        Jwt listIdp = jwtBuilder()
                .claim("identity_provider", List.of("entra-acme"))
                .claim("email_verified", true)
                .build();
        IdpVerificationResult r3 = evaluator.evaluate(listIdp);
        assertThat(r3.idpAlias()).isNull();
        assertThat(r3.verifiedExternalIdp()).isFalse();

        verifyNoInteractions(trustedIdpRepository);
        assertThatThrownBy(() -> evaluator.evaluate(null)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void evaluateShouldVerifyTrustedIdpEmailVerifiedAndExternalTenantPinning() {
        TrustedIdpEntity entra = trustedIdp("entra-acme", "tid-acme-1", "idp_tenant_id", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(entra));

        // Happy path with whitespace padding around claims
        Jwt valid = jwtBuilder()
                .claim("identity_provider", "  entra-acme ")
                .claim("email_verified", true)
                .claim("idp_tenant_id", " tid-acme-1 ")
                .build();
        IdpVerificationResult ok = evaluator.evaluate(valid);
        assertThat(ok.idpAlias()).isEqualTo("entra-acme");
        assertThat(ok.emailVerified()).isTrue();
        assertThat(ok.trustedIdpConfigured()).isTrue();
        assertThat(ok.trustedIdpEnabled()).isTrue();
        assertThat(ok.externalTenantMatched()).isTrue();
        assertThat(ok.verifiedExternalIdp()).isTrue();
        assertThat(ok.failureReason()).isNull();

        // email_verified=false or string "true" fails closed
        Jwt unverifiedEmail = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("email_verified", false)
                .claim("idp_tenant_id", "tid-acme-1")
                .build();
        IdpVerificationResult rUnverified = evaluator.evaluate(unverifiedEmail);
        assertThat(rUnverified.emailVerified()).isFalse();
        assertThat(rUnverified.externalTenantMatched()).isTrue();
        assertThat(rUnverified.verifiedExternalIdp()).isFalse();

        Jwt stringEmailVerified = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("email_verified", "true")
                .claim("idp_tenant_id", "tid-acme-1")
                .build();
        assertThat(evaluator.evaluate(stringEmailVerified).verifiedExternalIdp()).isFalse();

        // Mismatched / missing / non-string tenant claim fails closed
        Jwt wrongTid = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("email_verified", true)
                .claim("idp_tenant_id", "other-tid")
                .build();
        IdpVerificationResult rWrongTid = evaluator.evaluate(wrongTid);
        assertThat(rWrongTid.externalTenantMatched()).isFalse();
        assertThat(rWrongTid.verifiedExternalIdp()).isFalse();

        Jwt nonStringTid = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("email_verified", true)
                .claim("idp_tenant_id", Map.of("tid", "tid-acme-1"))
                .build();
        assertThat(evaluator.evaluate(nonStringTid).externalTenantMatched()).isFalse();

        // Disabled IdP fails closed
        entra.setEnabled(false);
        IdpVerificationResult rDisabled = evaluator.evaluate(valid);
        assertThat(rDisabled.trustedIdpConfigured()).isTrue();
        assertThat(rDisabled.trustedIdpEnabled()).isFalse();
        assertThat(rDisabled.verifiedExternalIdp()).isFalse();

        // Unconfigured IdP fails closed
        when(trustedIdpRepository.findByIdpAlias("unknown-idp")).thenReturn(Optional.empty());
        Jwt unknown = jwtBuilder()
                .claim("identity_provider", "unknown-idp")
                .claim("email_verified", true)
                .build();
        IdpVerificationResult rUnknown = evaluator.evaluate(unknown);
        assertThat(rUnknown.trustedIdpConfigured()).isFalse();
        assertThat(rUnknown.verifiedExternalIdp()).isFalse();

        // Custom tenantClaimName ("hd") and null/blank externalTenantId
        TrustedIdpEntity google = trustedIdp("google-acme", "acme.invalid", "hd", true);
        when(trustedIdpRepository.findByIdpAlias("google-acme")).thenReturn(Optional.of(google));
        Jwt googleJwt = jwtBuilder()
                .claim("identity_provider", "google-acme")
                .claim("email_verified", true)
                .claim("hd", "acme.invalid")
                .build();
        assertThat(evaluator.evaluate(googleJwt).verifiedExternalIdp()).isTrue();

        TrustedIdpEntity unpinned = trustedIdp("okta-open", "   ", null, true);
        when(trustedIdpRepository.findByIdpAlias("okta-open")).thenReturn(Optional.of(unpinned));
        Jwt oktaJwt = jwtBuilder()
                .claim("identity_provider", "okta-open")
                .claim("email_verified", true)
                .build();
        // Unpinned IdP (blank/null externalTenantId) fails closed: never treated as a verified external IdP
        IdpVerificationResult oktaRes = evaluator.evaluate(oktaJwt);
        assertThat(oktaRes.externalTenantMatched()).isFalse();
        assertThat(oktaRes.verifiedExternalIdp()).isFalse();
        assertThat(oktaRes.failureReason()).isEqualTo("EXTERNAL_TENANT_MISMATCH");
    }

    @Test
    void assertReturningUserAdmittedShouldEnforceIdentitySourceTrustAndTenantPin() {
        TrustedIdpEntity entra = trustedIdp("entra-acme", "tid-acme-1", "idp_tenant_id", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(entra));

        UserEntity localUser = new UserEntity();
        localUser.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        localUser.setIdpAlias(null);

        Jwt localJwt = jwtBuilder().build();
        Jwt blankIdpLocalJwt = jwtBuilder().claim("identity_provider", "  ").build();
        Jwt switchedToExternalJwt = jwtBuilder().claim("identity_provider", "entra-acme").build();

        assertThatCode(() -> evaluator.assertReturningUserAdmitted(localUser, localJwt)).doesNotThrowAnyException();
        assertThatCode(() -> evaluator.assertReturningUserAdmitted(localUser, blankIdpLocalJwt))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(localUser, switchedToExternalJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDENTITY_SOURCE_MISMATCH));

        UserEntity externalUser = new UserEntity();
        externalUser.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        externalUser.setIdpAlias("entra-acme");

        Jwt matchingExternalJwt = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-acme-1")
                .claim("email_verified", false)
                .build();
        assertThatCode(() -> evaluator.assertReturningUserAdmitted(externalUser, matchingExternalJwt))
                .doesNotThrowAnyException();

        // Missing or wrong identity_provider claim -> 403 IDENTITY_SOURCE_MISMATCH
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(externalUser, localJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDENTITY_SOURCE_MISMATCH));
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(
                externalUser, jwtBuilder().claim("identity_provider", "other-idp").build()))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDENTITY_SOURCE_MISMATCH));

        // Corrupt user missing idpAlias -> 403 IDENTITY_SOURCE_MISMATCH
        UserEntity missingAliasUser = new UserEntity();
        missingAliasUser.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        missingAliasUser.setIdpAlias(" ");
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(missingAliasUser, matchingExternalJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDENTITY_SOURCE_MISMATCH));

        // Mismatched external_tenant_id -> 403 IDP_TRUST_REVOKED
        Jwt mismatchedTidJwt = jwtBuilder()
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "evil-tid")
                .build();
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(externalUser, mismatchedTidJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Disabled trusted IdP -> 403 IDP_TRUST_REVOKED
        entra.setEnabled(false);
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(externalUser, matchingExternalJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Removed trusted IdP -> 403 IDP_TRUST_REVOKED
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(externalUser, matchingExternalJwt))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Null externalTenantId (unpinned IdP) fails closed for returning users -> 403 IDP_TRUST_REVOKED
        TrustedIdpEntity openIdp = trustedIdp("entra-acme", null, " ", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(openIdp));
        assertThatThrownBy(() -> evaluator.assertReturningUserAdmitted(
                externalUser, jwtBuilder().claim("identity_provider", "entra-acme").build()))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Configured externalTenantId with blank tenantClaimName falls back to idp_tenant_id
        TrustedIdpEntity defaultClaimIdp = trustedIdp("entra-acme", "tid-acme-1", " ", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(defaultClaimIdp));
        assertThatCode(() -> evaluator.assertReturningUserAdmitted(externalUser, matchingExternalJwt))
                .doesNotThrowAnyException();
    }

    private static Jwt.Builder jwtBuilder() {
        return Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("sub-1")
                .claim("iss", "http://localhost:8080/realms/acme");
    }

    private static TrustedIdpEntity trustedIdp(
            String alias, String externalTenantId, String tenantClaimName, boolean enabled) {
        TrustedIdpEntity entity = new TrustedIdpEntity();
        entity.setId(201L);
        entity.setIdpAlias(alias);
        entity.setExternalTenantId(externalTenantId);
        entity.setTenantClaimName(tenantClaimName);
        entity.setEnabled(enabled);
        return entity;
    }
}
