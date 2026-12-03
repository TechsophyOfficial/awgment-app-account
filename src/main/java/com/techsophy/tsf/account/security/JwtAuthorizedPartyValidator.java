package com.techsophy.tsf.account.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collection;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Requires the {@code azp} (authorized party) claim to name an explicitly trusted client.
 *
 * <p>Keycloak's built-in "audience resolve" mapper adds {@code aud=awgment-account} to tokens minted by ANY client in
 * the realm whose user holds {@code awgment-account} roles (new clients default to full scope). Validating {@code aud}
 * alone therefore lets a token issued to an unrelated or low-trust application be replayed against this IAM API.
 * This validator pins accepted tokens to the configured front-end and service-account clients.</p>
 */
public class JwtAuthorizedPartyValidator implements OAuth2TokenValidator<Jwt> {

    private static final String CLAIM_AZP = "azp";

    private final Set<String> allowedParties;
    private final OAuth2Error untrustedPartyError = new OAuth2Error(
            OAuth2ErrorCodes.INVALID_TOKEN,
            "The token was not issued to a trusted client (azp).",
            null
    );

    public JwtAuthorizedPartyValidator(Collection<String> allowedParties) {
        Set<String> normalized = allowedParties == null ? Set.of() : allowedParties.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(party -> !party.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("At least one trusted authorized party (azp) must be configured");
        }
        this.allowedParties = normalized;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        if (jwt == null) {
            return OAuth2TokenValidatorResult.failure(untrustedPartyError);
        }
        Object azp = jwt.getClaims().get(CLAIM_AZP);
        if (azp instanceof String party && allowedParties.contains(party)) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(untrustedPartyError);
    }
}
