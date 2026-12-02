package com.techsophy.tsf.account.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtAuthorizedPartyValidatorTest {

    private final JwtAuthorizedPartyValidator validator =
            new JwtAuthorizedPartyValidator(List.of("awgment-web", " awgment-service-client "));

    @Test
    void constructorShouldRejectEmptyAllowlist() {
        assertThatThrownBy(() -> new JwtAuthorizedPartyValidator(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new JwtAuthorizedPartyValidator(List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new JwtAuthorizedPartyValidator(Arrays.asList(null, " ")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldAcceptOnlyAllowlistedAuthorizedParties() {
        assertThat(validator.validate(jwt("awgment-web")).hasErrors()).isFalse();
        assertThat(validator.validate(jwt("awgment-service-client")).hasErrors()).isFalse();

        // Token minted for an unrelated client in the same realm (cross-client replay) is rejected
        assertInvalid(validator.validate(jwt("random-partner-app")));
        assertInvalid(validator.validate(jwt("AWGMENT-WEB")));
        assertInvalid(validator.validate(jwt(null)));
        assertInvalid(validator.validate(null));
        Jwt numericAzp = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "s").claim("azp", 42)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        assertInvalid(validator.validate(numericAzp));
    }

    @Test
    void propertiesShouldUnionHumanAndServiceClientsAndNormalize() {
        AwgmentSecurityProperties props = new AwgmentSecurityProperties();
        assertThat(props.allowedAuthorizedParties())
                .containsExactlyInAnyOrder("awgment-web", "awgment-platform-cli", "awgment-service-client");

        props.setTrustedHumanClients(Arrays.asList(" portal ", null, "", "portal"));
        props.setServiceAccountClients(List.of("svc-a"));
        assertThat(props.getTrustedHumanClients()).containsExactly("portal");
        assertThat(props.allowedAuthorizedParties()).isEqualTo(Set.of("portal", "svc-a"));

        props.setTrustedHumanClients(null);
        props.setServiceAccountClients(null);
        assertThat(props.allowedAuthorizedParties()).isEmpty();
        props.setTrustedHumanClients(List.of());
        assertThat(props.getTrustedHumanClients()).isEmpty();
    }

    private static Jwt jwt(String azp) {
        Jwt.Builder builder = Jwt.withTokenValue("token").header("alg", "RS256").claim("sub", "user-1")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300));
        if (azp != null) {
            builder.claim("azp", azp);
        }
        return builder.build();
    }

    private static void assertInvalid(OAuth2TokenValidatorResult result) {
        assertThat(result.hasErrors()).isTrue();
        assertThat(result.getErrors()).anySatisfy(e -> assertThat(e.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_TOKEN));
    }
}
