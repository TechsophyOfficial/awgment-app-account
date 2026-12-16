package com.techsophy.tsf.account.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DelegatedActorDetectorTest {

    private static AwgmentSecurityProperties props(List<String> actors) {
        AwgmentSecurityProperties p = new AwgmentSecurityProperties();
        p.setDelegationActorClients(actors);
        return p;
    }

    private static Jwt jwt(Map<String, Object> extra) {
        Map<String, Object> claims = new HashMap<>(Map.of("sub", "user-1"));
        claims.putAll(extra);
        return new Jwt("t", Instant.now(), Instant.now().plusSeconds(60), Map.of("alg", "RS256"), claims);
    }

    private static Map<String, Object> act(String clientId) {
        return Map.of("client_id", clientId);
    }

    @Test
    void acceptsActorOnTheAllowlistWhenTheTokenWasIssuedToThatClient() {
        DelegatedActorDetector d = new DelegatedActorDetector(props(List.of("awgment-service-client")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("act", act("awgment-service-client"),
                "azp", "awgment-service-client")))).contains("awgment-service-client");
    }

    @Test
    void offByDefaultEvenWithAValidLookingClaim() {
        DelegatedActorDetector d = new DelegatedActorDetector(new AwgmentSecurityProperties());
        assertThat(d.verifiedActorClientId(jwt(Map.of("act", act("awgment-service-client"),
                "azp", "awgment-service-client")))).isEmpty();
    }

    @Test
    void ignoresActorsThatAreNotListed() {
        DelegatedActorDetector d = new DelegatedActorDetector(props(List.of("awgment-service-client")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("act", act("other-client"), "azp", "other-client")))).isEmpty();
    }

    @Test
    void ignoresAForgedActClaimOnAPersonsOwnToken() {
        DelegatedActorDetector d = new DelegatedActorDetector(props(List.of("awgment-service-client")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("act", act("awgment-service-client"),
                "azp", "awgment-web")))).isEmpty();
        assertThat(d.verifiedActorClientId(jwt(Map.of("act", act("awgment-service-client"))))).isEmpty();
    }

    @Test
    void ignoresMalformedActClaims() {
        DelegatedActorDetector d = new DelegatedActorDetector(props(List.of("awgment-service-client")));
        for (Object bad : List.of("awgment-service-client", List.of("x"), Map.of(), Map.of("client_id", 5),
                Map.of("client_id", " "), Map.of("sub", "awgment-service-client"))) {
            assertThat(d.verifiedActorClientId(jwt(Map.of("act", bad, "azp", "awgment-service-client")))).isEmpty();
        }
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "awgment-service-client")))).isEmpty();
        assertThat(d.verifiedActorClientId(null)).isEmpty();
    }

    @Test
    void aBrowserClientCanNeverBeAnActor() {
        AwgmentSecurityProperties p = props(List.of("awgment-web", "awgment-service-client"));
        assertThat(p.effectiveDelegationActorClients()).containsExactly("awgment-service-client");
        assertThat(new DelegatedActorDetector(p).verifiedActorClientId(
                jwt(Map.of("act", act("awgment-web"), "azp", "awgment-web")))).isEmpty();
    }

    @Test
    void actorsAreAcceptedAsTokenAudiencesAndNullDependenciesFail() {
        assertThat(props(List.of(" dedicated-actor ", "", "dedicated-actor")).allowedAuthorizedParties())
                .contains("dedicated-actor");
        assertThatThrownBy(() -> new DelegatedActorDetector(null)).isInstanceOf(NullPointerException.class);
    }

    private static AwgmentSecurityProperties exchangeProps(List<String> clients) {
        AwgmentSecurityProperties p = new AwgmentSecurityProperties();
        p.setDelegationExchangeActorClients(clients);
        return p;
    }

    @Test
    void exchangeOnlyClientIsTheActorWhenThereIsNoActClaim() {
        DelegatedActorDetector d = new DelegatedActorDetector(exchangeProps(List.of(" exchange-svc ")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "exchange-svc")))).contains("exchange-svc");
    }

    @Test
    void exchangeRouteIsOffByDefaultAndIgnoresOtherClients() {
        assertThat(new DelegatedActorDetector(new AwgmentSecurityProperties())
                .verifiedActorClientId(jwt(Map.of("azp", "exchange-svc")))).isEmpty();
        DelegatedActorDetector d = new DelegatedActorDetector(exchangeProps(List.of("exchange-svc")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "awgment-web")))).isEmpty();
        assertThat(d.verifiedActorClientId(jwt(Map.of()))).isEmpty();
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", 5)))).isEmpty();
    }

    @Test
    void exchangeRouteNeedsASubjectAndNeverAcceptsABrowserClient() {
        DelegatedActorDetector d = new DelegatedActorDetector(exchangeProps(List.of("exchange-svc", "awgment-web")));
        Jwt noSubject = new Jwt("t", Instant.now(), Instant.now().plusSeconds(60), Map.of("alg", "RS256"),
                Map.of("azp", "exchange-svc"));
        assertThat(d.verifiedActorClientId(noSubject)).isEmpty();
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "awgment-web")))).isEmpty();
    }

    @Test
    void aTokenWithAnActClaimIsJudgedByTheActRouteOnly() {
        DelegatedActorDetector d = new DelegatedActorDetector(exchangeProps(List.of("exchange-svc")));
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "exchange-svc", "act", act("other"))))).isEmpty();
        assertThat(d.verifiedActorClientId(jwt(Map.of("azp", "exchange-svc", "act", "junk")))).isEmpty();
    }
}
