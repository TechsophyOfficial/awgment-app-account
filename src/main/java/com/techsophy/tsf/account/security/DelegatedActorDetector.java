package com.techsophy.tsf.account.security;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Recognises a token that a trusted service client obtained to act for a user (RFC 8693 {@code act} claim).
 *
 * <p>The claim is only believed when all of these hold: it is an object with a {@code client_id}, that client is on the
 * delegation allowlist, and the token was issued to that same client ({@code azp}). A person's own token has
 * {@code azp} of a browser client, so a forged or mapped {@code act} claim on it is ignored.
 *
 * <p>Second route, for Keycloak without the preview delegation feature: a token with NO {@code act} claim whose
 * {@code azp} is on the exchange-only list. Plain RFC 8693 exchange issues the user's token to the calling client
 * ({@code azp}), and an exchange-only client has no login flow, so that is the only way it can hold a user's token.
 * A token that does carry an {@code act} claim is judged by the first route only.
 */
@Component
public class DelegatedActorDetector {

    private static final String CLAIM_ACT = "act";
    private static final String CLAIM_CLIENT_ID = "client_id";
    private static final String CLAIM_AZP = "azp";

    private final Set<String> allowedActors;
    private final Set<String> exchangeActors;

    public DelegatedActorDetector(AwgmentSecurityProperties properties) {
        Objects.requireNonNull(properties, "properties must not be null");
        this.allowedActors = properties.effectiveDelegationActorClients();
        this.exchangeActors = properties.effectiveDelegationExchangeActorClients();
    }

    /** The verified actor client id, or empty when the token does not carry a trustworthy {@code act} claim. */
    public Optional<String> verifiedActorClientId(Jwt jwt) {
        if (jwt == null || (allowedActors.isEmpty() && exchangeActors.isEmpty())) {
            return Optional.empty();
        }
        if (!jwt.getClaims().containsKey(CLAIM_ACT)) {
            return exchangeActorFromAzp(jwt);
        }
        if (allowedActors.isEmpty() || !(jwt.getClaims().get(CLAIM_ACT) instanceof Map<?, ?> act)) {
            return Optional.empty();
        }
        if (!(act.get(CLAIM_CLIENT_ID) instanceof String actor) || actor.isBlank() || !allowedActors.contains(actor)) {
            return Optional.empty();
        }
        if (!(jwt.getClaims().get(CLAIM_AZP) instanceof String azp) || !actor.equals(azp)) {
            return Optional.empty();
        }
        return Optional.of(actor);
    }

    private Optional<String> exchangeActorFromAzp(Jwt jwt) {
        if (jwt.getClaims().get(CLAIM_AZP) instanceof String azp && exchangeActors.contains(azp)
                && jwt.getSubject() != null && !jwt.getSubject().isBlank()) {
            return Optional.of(azp);
        }
        return Optional.empty();
    }
}
