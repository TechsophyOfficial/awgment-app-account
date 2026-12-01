package com.techsophy.tsf.account.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpEvaluator;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class UserApprovalGatekeeperFilterTest {

    private UserRepository userRepository;
    private TrustedIdpRepository trustedIdpRepository;
    private UserApprovalGatekeeperFilter filter;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        userRepository = mock(UserRepository.class);
        trustedIdpRepository = mock(TrustedIdpRepository.class);

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setServiceAccountClients(List.of("awgment-service-client"));

        filter = new UserApprovalGatekeeperFilter(
                userRepository,
                new TrustedIdpEvaluator(trustedIdpRepository),
                new ServiceAccountPrincipalDetector(secProps),
                new ObjectMapper()
        );
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    void shouldBypassUnauthenticatedNonJwtPublicProbesPlatformRoutesDefaultTenantAndVerifiedServiceAccount()
            throws Exception {
        TenantContext.setTenantId("acme");
        AtomicInteger chainCalls = new AtomicInteger(0);
        FilterChain chain = (req, res) -> chainCalls.incrementAndGet();

        // 1. Null authentication
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                new MockHttpServletResponse(), chain);

        // 2. Non-JWT authentication (@WithMockUser)
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "mock-admin", "N/A", List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                new MockHttpServletResponse(), chain);

        // 3. Human JWT on public health probes, platform routes, and onboarding POST (with matrix/double-slash)
        Jwt humanJwt = humanJwt("sub-unstaged", null, null);
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(humanJwt, List.of()));
        filter.doFilter(new MockHttpServletRequest("GET", "/actuator/health/liveness"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("HEAD", "/actuator/health/liveness"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("GET", "/actuator/health/readiness"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("HEAD", "/actuator/health/readiness"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/tenants"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("POST", "/accounts/v2/onboarding/session"),
                new MockHttpServletResponse(), chain);
        filter.doFilter(new MockHttpServletRequest("POST", "/accounts/v2//onboarding/session;v=1"),
                new MockHttpServletResponse(), chain);

        // 4. Verified service account bypasses
        Jwt svcJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("svc-sub")
                .claim("client_id", "awgment-service-client")
                .claim("azp", "awgment-service-client")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(svcJwt, List.of()));
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users"),
                new MockHttpServletResponse(), chain);

        // 5. DEFAULT_TENANT bypasses
        TenantContext.clear();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(humanJwt, List.of()));
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                new MockHttpServletResponse(), chain);

        assertThat(chainCalls.get()).isEqualTo(11);
        verifyNoInteractions(userRepository, trustedIdpRepository);
    }

    @Test
    void shouldFailClosedOnPathTricksAndMissingPendingRejectedOrDisabledUsers() throws Exception {
        TenantContext.setTenantId("acme");
        Jwt humanJwt = humanJwt("sub-1", null, null);
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(humanJwt, List.of()));

        when(userRepository.findByKeycloakSub("sub-1")).thenReturn(Optional.empty());

        // Path tricks and non-GET/HEAD verbs on health probes must NOT bypass gatekeeper
        for (String[] methodAndPath : new String[][]{
                {"POST", "/actuator/health/liveness"},
                {"DELETE", "/actuator/health/readiness"},
                {"GET", "/accounts/v2/onboarding/session"},
                {"POST", "/accounts/v2/onboarding/session/extra"},
                {"POST", "/accounts/v2/onboarding/../users/me"},
                {"GET", "/accounts/v2/tenants-evil/users"},
                {"GET", "/accounts/v2/tenants/../users/me"},
                {"GET", "/accounts/v2/users/me"}
        }) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            AtomicInteger calls = new AtomicInteger(0);
            filter.doFilter(new MockHttpServletRequest(methodAndPath[0], methodAndPath[1]),
                    res, (req, resp) -> calls.incrementAndGet());
            assertThat(calls.get()).isZero();
            assertThat(res.getStatus()).isEqualTo(403);
            assertThat(res.getContentType()).isEqualTo("application/problem+json;charset=UTF-8");
            assertThat(res.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
            assertThat(res.getHeader("X-Frame-Options")).isEqualTo("DENY");
            assertThat(res.getContentAsString()).contains("\"errorCode\":\"ACCESS_PENDING_APPROVAL\"");
        }

        // Blank subject fails closed without DB query
        Jwt blankSubJwt = humanJwt("   ", null, null);
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(blankSubJwt, List.of()));
        MockHttpServletResponse blankSubRes = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"), blankSubRes, (req, resp) -> {});
        assertThat(blankSubRes.getStatus()).isEqualTo(403);
        assertThat(blankSubRes.getContentAsString()).contains("\"errorCode\":\"ACCESS_PENDING_APPROVAL\"");
        verify(userRepository, never()).findByKeycloakSub("   ");

        // PENDING_APPROVAL, REJECTED, DISABLED
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(humanJwt, List.of()));
        for (Object[] tc : new Object[][]{
                {UserStatus.PENDING_APPROVAL, "ACCESS_PENDING_APPROVAL"},
                {UserStatus.REJECTED, "ACCESS_REJECTED"},
                {UserStatus.DISABLED, "ACCESS_DISABLED"}
        }) {
            UserEntity user = user("sub-1", (UserStatus) tc[0], IdentitySource.KEYCLOAK_LOCAL, null);
            when(userRepository.findByKeycloakSub("sub-1")).thenReturn(Optional.of(user));
            MockHttpServletResponse res = new MockHttpServletResponse();
            AtomicInteger calls = new AtomicInteger(0);
            filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                    res, (req, resp) -> calls.incrementAndGet());
            assertThat(calls.get()).isZero();
            assertThat(res.getStatus()).isEqualTo(403);
            assertThat(res.getContentAsString()).contains("\"errorCode\":\"" + tc[1] + "\"");
        }
    }

    @Test
    void shouldEnforceReturningTrustedIdpAdmissionAndIdentitySourceMatchForActiveUsers() throws Exception {
        TenantContext.setTenantId("acme");

        // 1. Active local user passes without external IdP claim
        UserEntity localUser = user("sub-local", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, null);
        when(userRepository.findByKeycloakSub("sub-local")).thenReturn(Optional.of(localUser));
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(humanJwt("sub-local", null, null), List.of()));
        AtomicInteger localCalls = new AtomicInteger(0);
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                new MockHttpServletResponse(), (req, resp) -> localCalls.incrementAndGet());
        assertThat(localCalls.get()).isEqualTo(1);

        // 2. Local user presenting external IdP claim -> 403 IDENTITY_SOURCE_MISMATCH
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(humanJwt("sub-local", "entra-acme", "tid-1"), List.of()));
        MockHttpServletResponse mismatchRes = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                mismatchRes, (req, resp) -> localCalls.incrementAndGet());
        assertThat(localCalls.get()).isEqualTo(1);
        assertThat(mismatchRes.getStatus()).isEqualTo(403);
        assertThat(mismatchRes.getContentAsString()).contains("\"errorCode\":\"IDENTITY_SOURCE_MISMATCH\"");

        // 3. Active EXTERNAL_IDP user with enabled matching IdP passes; disabled IdP fails with 403 IDP_TRUST_REVOKED
        UserEntity extUser = user("sub-ext", UserStatus.ACTIVE, IdentitySource.EXTERNAL_IDP, "entra-acme");
        TrustedIdpEntity idp = new TrustedIdpEntity();
        idp.setId(91L);
        idp.setIdpAlias("entra-acme");
        idp.setExternalTenantId("tid-1");
        idp.setTenantClaimName("idp_tenant_id");
        idp.setEnabled(true);
        when(userRepository.findByKeycloakSub("sub-ext")).thenReturn(Optional.of(extUser));
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(idp));

        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(humanJwt("sub-ext", "entra-acme", "tid-1"), List.of()));
        AtomicInteger extCalls = new AtomicInteger(0);
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                new MockHttpServletResponse(), (req, resp) -> extCalls.incrementAndGet());
        assertThat(extCalls.get()).isEqualTo(1);

        idp.setEnabled(false);
        MockHttpServletResponse revokedRes = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/accounts/v2/users/me"),
                revokedRes, (req, resp) -> extCalls.incrementAndGet());
        assertThat(extCalls.get()).isEqualTo(1);
        assertThat(revokedRes.getStatus()).isEqualTo(403);
        assertThat(revokedRes.getContentAsString()).contains("\"errorCode\":\"IDP_TRUST_REVOKED\"");
    }

    private static Jwt humanJwt(String sub, String idpAlias, String tid) {
        Jwt.Builder builder = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(sub)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300));
        if (idpAlias != null) {
            builder.claim("identity_provider", idpAlias);
        }
        if (tid != null) {
            builder.claim("idp_tenant_id", tid);
        }
        return builder.build();
    }

    private static UserEntity user(String sub, UserStatus status, IdentitySource source, String idpAlias) {
        UserEntity user = new UserEntity();
        user.setId(401L);
        user.setKeycloakSub(sub);
        user.setUserName("user");
        user.setEmailId("user" + "@" + "acme.invalid");
        user.setStatus(status);
        user.setIdentitySource(source);
        user.setIdpAlias(idpAlias);
        return user;
    }
}
