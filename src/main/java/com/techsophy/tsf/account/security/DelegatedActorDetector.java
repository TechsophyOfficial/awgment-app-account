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
 */
@Component
public class DelegatedActorDetector {

    private static final String CLAIM_ACT = "act";
    private static final String CLAIM_CLIENT_ID = "client_id";
    private static final String CLAIM_AZP = "azp";

    private final Set<String> allowedActors;

    public DelegatedActorDetector(AwgmentSecurityProperties properties) {
        Objects.requireNonNull(properties, "properties must not be null");
        this.allowedActors = properties.effectiveDelegationActorClients();
    }

    /** The verified actor client id, or empty when the token does not carry a trustworthy {@code act} claim. */
    public Optional<String> verifiedActorClientId(Jwt jwt) {
        if (jwt == null || allowedActors.isEmpty()) {
            return Optional.empty();
        }
        if (!(jwt.getClaims().get(CLAIM_ACT) instanceof Map<?, ?> act)) {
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
}
