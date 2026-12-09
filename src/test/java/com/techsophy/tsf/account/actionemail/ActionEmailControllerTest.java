package com.techsophy.tsf.account.actionemail;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.actionemail.dto.ActionEmailResponse;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.security.DelegatedActorDetector;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;
import org.springframework.validation.beanvalidation.MethodValidationInterceptor;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ActionEmailControllerTest {

    private ActionEmailService actionEmailService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        actionEmailService = mock(ActionEmailService.class);

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        secProps.setPlatformRealm("platform");
        ServiceAccountPrincipalDetector detector = new ServiceAccountPrincipalDetector(secProps);
        CallerPrincipalResolver callerResolver = new CallerPrincipalResolver(detector, new DelegatedActorDetector(secProps), secProps);

        ObjectMapper strictMapper = Jackson2ObjectMapperBuilder.json()
                .failOnUnknownProperties(true)
                .build();
        LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();

        ProxyFactory proxyFactory = new ProxyFactory(
                new ActionEmailController(actionEmailService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        ActionEmailController validatedController = (ActionEmailController) proxyFactory.getProxy();

        mockMvc = MockMvcBuilders.standaloneSetup(validatedController)
                .setControllerAdvice(new GlobalExceptionHandler())
                .setMessageConverters(new MappingJackson2HttpMessageConverter(strictMapper))
                .setValidator(validator)
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .build();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    void shouldHandleChangePasswordResetAndResendInviteWithEmptyOrEmptyJsonBody() throws Exception {
        bindJwtAuth("acme", "user-sub-1", List.of("awgment-user"));
        CallerPrincipal userCaller = new CallerPrincipal("user-sub-1", "acme", Set.of("awgment-user"), false);
        when(actionEmailService.requestSelfPasswordChange(eq(userCaller)))
                .thenReturn(new ActionEmailResponse(
                        2001L, 8101L, List.of("UPDATE_PASSWORD"), OutboxStatus.PENDING, 60L, 3600));

        // Empty body
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.userId").value(2001))
                .andExpect(jsonPath("$.outboxEventId").value(8101))
                .andExpect(jsonPath("$.actions[0]").value("UPDATE_PASSWORD"))
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.cooldownSeconds").value(60))
                .andExpect(jsonPath("$.lifespanSeconds").value(3600));

        // Empty JSON object {}
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.outboxEventId").value(8101));

        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));
        CallerPrincipal opCaller = new CallerPrincipal("op-sub-1", "acme", Set.of("awgment-account-all"), false);

        when(actionEmailService.requestPasswordReset(eq(2002L), eq(opCaller)))
                .thenReturn(new ActionEmailResponse(
                        2002L, 8102L, List.of("UPDATE_PASSWORD"), OutboxStatus.PENDING, 60L, 3600));
        mockMvc.perform(post("/accounts/v2/keycloak/users/2002/password-reset"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.userId").value(2002))
                .andExpect(jsonPath("$.actions[0]").value("UPDATE_PASSWORD"));

        when(actionEmailService.resendInvite(eq(2003L), eq(opCaller)))
                .thenReturn(new ActionEmailResponse(
                        2003L, 8103L, List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), OutboxStatus.PENDING, 60L, 3600));
        mockMvc.perform(post("/accounts/v2/users/2003/resend-invite")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.userId").value(2003))
                .andExpect(jsonPath("$.actions[0]").value("UPDATE_PASSWORD"))
                .andExpect(jsonPath("$.actions[1]").value("VERIFY_EMAIL"));

        verify(actionEmailService).requestPasswordReset(2002L, opCaller);
        verify(actionEmailService).resendInvite(2003L, opCaller);
    }

    @Test
    void shouldReturnProblemDetailWithRetryAfterAndRejectUnknownJsonProperties() throws Exception {
        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));
        CallerPrincipal opCaller = new CallerPrincipal("op-sub-1", "acme", Set.of("awgment-account-all"), false);

        // Unknown JSON properties rejected via Jackson fail-on-unknown-properties
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"password\":\"Secret123!\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(post("/accounts/v2/keycloak/users/2001/password-reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"actions\":[\"ADMIN\"]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(post("/accounts/v2/users/2001/resend-invite")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"unknownField\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        verifyNoInteractions(actionEmailService);

        // 429 RATE_LIMIT_EXCEEDED includes Retry-After header
        when(actionEmailService.requestPasswordReset(eq(2001L), eq(opCaller)))
                .thenThrow(ApiException.rateLimited("Please wait before requesting another action email.", 47L));

        mockMvc.perform(post("/accounts/v2/keycloak/users/2001/password-reset"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "47"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("RATE_LIMIT_EXCEEDED"));

        // 400 PASSWORD_MANAGED_BY_EXTERNAL_IDP
        when(actionEmailService.resendInvite(eq(2004L), eq(opCaller)))
                .thenThrow(new ApiException(
                        ApiErrorCode.PASSWORD_MANAGED_BY_EXTERNAL_IDP,
                        "Password management is delegated to the external identity provider."));

        mockMvc.perform(post("/accounts/v2/users/2004/resend-invite"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PASSWORD_MANAGED_BY_EXTERNAL_IDP"));
    }

    private static void bindJwtAuth(String realm, String sub, List<String> roles) {
        TenantContext.setTenantId(realm);
        Jwt jwt = new Jwt(
                "mock-token",
                Instant.now().minusSeconds(5),
                Instant.now().plusSeconds(300),
                Map.of("alg", "RS256"),
                Map.of(
                        "sub", sub,
                        "iss", "http://localhost:8080/realms/" + realm,
                        "aud", List.of("awgment-account")
                )
        );
        List<SimpleGrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .toList();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, authorities, sub));
    }
}
