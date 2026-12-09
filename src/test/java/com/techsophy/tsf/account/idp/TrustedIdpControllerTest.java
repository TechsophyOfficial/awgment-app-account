package com.techsophy.tsf.account.idp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.idp.dto.CreateTrustedIdpRequest;
import com.techsophy.tsf.account.idp.dto.TrustedIdpResponse;
import com.techsophy.tsf.account.idp.dto.UpdateTrustedIdpRequest;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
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
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TrustedIdpControllerTest {

    private TrustedIdpService trustedIdpService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        trustedIdpService = mock(TrustedIdpService.class);

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        secProps.setPlatformRealm("platform");
        secProps.setServiceAccountClients(List.of("awgment-service-client"));
        ServiceAccountPrincipalDetector detector = new ServiceAccountPrincipalDetector(secProps);
        com.techsophy.tsf.account.security.CallerPrincipalResolver callerResolver =
                new com.techsophy.tsf.account.security.CallerPrincipalResolver(detector, new com.techsophy.tsf.account.security.DelegatedActorDetector(secProps), secProps);

        ObjectMapper strictMapper = Jackson2ObjectMapperBuilder.json()
                .failOnUnknownProperties(true)
                .build();
        LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();

        ProxyFactory proxyFactory = new ProxyFactory(new TrustedIdpController(trustedIdpService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        TrustedIdpController controller = (TrustedIdpController) proxyFactory.getProxy();

        mockMvc = MockMvcBuilders.standaloneSetup(controller)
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
    void crudEndpointsShouldMapHttpStatusesHeadersAndCallerPrincipal() throws Exception {
        bindApproverJwt("acme", "approver-sub-1");

        TrustedIdpResponse created = response(3001L, "entra-acme", "tid-1", "idp_tenant_id", true, 0L);
        when(trustedIdpService.createTrustedIdp(
                any(CreateTrustedIdpRequest.class),
                eq(new CallerPrincipal("approver-sub-1", "acme", Set.of("awgment-account-admin"), false))))
                .thenReturn(created);

        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\",\"externalTenantId\":\"tid-1\"}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "/accounts/v2/trusted-idps/3001"))
                .andExpect(jsonPath("$.id").value(3001L))
                .andExpect(jsonPath("$.idpAlias").value("entra-acme"))
                .andExpect(jsonPath("$.tenantClaimName").value("idp_tenant_id"))
                .andExpect(jsonPath("$.enabled").value(true));

        when(trustedIdpService.listTrustedIdps(0, 20))
                .thenReturn(new PageResponse<>(List.of(created), 0, 20, 1L, 1));
        mockMvc.perform(get("/accounts/v2/trusted-idps"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].idpAlias").value("entra-acme"))
                .andExpect(jsonPath("$.totalElements").value(1));

        when(trustedIdpService.getTrustedIdp(3001L)).thenReturn(created);
        mockMvc.perform(get("/accounts/v2/trusted-idps/3001"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(3001L));

        TrustedIdpResponse updated = response(3001L, "entra-acme", "tid-1", "idp_tenant_id", false, 1L);
        when(trustedIdpService.updateTrustedIdp(eq(3001L), any(UpdateTrustedIdpRequest.class), any()))
                .thenReturn(updated);
        mockMvc.perform(put("/accounts/v2/trusted-idps/3001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false,\"version\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.version").value(1L));

        doNothing().when(trustedIdpService).deleteTrustedIdp(eq(3001L), any());
        mockMvc.perform(delete("/accounts/v2/trusted-idps/3001"))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));
        verify(trustedIdpService).deleteTrustedIdp(eq(3001L), any());
    }

    @Test
    void shouldRejectImmutableFieldMutationBoplaAndInvalidPaginationOrErrorStatuses() throws Exception {
        bindApproverJwt("acme", "approver-sub-1");

        // Attempting to mutate idpAlias on PUT -> 400 IMMUTABLE_FIELD_MODIFICATION
        mockMvc.perform(put("/accounts/v2/trusted-idps/3001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"hijack\",\"enabled\":true,\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // Unknown field on POST -> 400 IMMUTABLE_FIELD_MODIFICATION
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\",\"id\":1}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // Missing required fields on POST/PUT & out-of-bounds pagination -> 400 VALIDATION_FAILED
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(put("/accounts/v2/trusted-idps/3001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":null,\"version\":null}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/trusted-idps").param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
        mockMvc.perform(get("/accounts/v2/trusted-idps").param("size", "101"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        verifyNoInteractions(trustedIdpService);

        doThrow(new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION, "in use"))
                .when(trustedIdpService).deleteTrustedIdp(eq(3001L), any());
        mockMvc.perform(delete("/accounts/v2/trusted-idps/3001"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("INVALID_STATE_TRANSITION"));
    }

    @Test
    void shouldResolveCallerPrincipalAcrossTenantContextNonJwtAndEdgeFallbacks() throws Exception {
        TrustedIdpResponse created = response(3002L, "okta-beta", null, "idp_tenant_id", true, 0L);
        when(trustedIdpService.createTrustedIdp(any(CreateTrustedIdpRequest.class), any()))
                .thenReturn(created);

        // 1. TenantContext override + UsernamePasswordAuthenticationToken
        TenantContext.setTenantId("beta");
        SecurityContextHolder.getContext().setAuthentication(
                new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                        "mock-approver", "n/a",
                        List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"okta-beta\"}"))
                .andExpect(status().isCreated());
        verify(trustedIdpService).createTrustedIdp(
                any(), eq(new CallerPrincipal("mock-approver", "beta", Set.of("awgment-account-admin"), false)));

        // 2. Empty SecurityContextHolder
        TenantContext.clear();
        SecurityContextHolder.clearContext();
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"okta-beta\"}"))
                .andExpect(status().isCreated());
        verify(trustedIdpService).createTrustedIdp(any(), eq(new CallerPrincipal(null, "public", Set.of(), false)));

        // 3. Blank subject, blank authority, untrusted issuer
        Jwt untrustedJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(" ")
                .claim("iss", "https://attacker.invalid/realms/acme")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(
                untrustedJwt,
                List.of((org.springframework.security.core.GrantedAuthority) () -> " "),
                " "
        ));
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"okta-beta\"}"))
                .andExpect(status().isCreated());

        // 4. Invalid tenant realm in issuer ("public") + null authorities + null auth name
        Jwt invalidRealmJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .claim("iss", "http://localhost:8080/realms/public")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(invalidRealmJwt, null, null) {
            @Override
            public String getName() {
                return null;
            }
        });
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"okta-beta\"}"))
                .andExpect(status().isCreated());

        // 5. Missing issuer + non-blank subject
        Jwt noIssJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("sub-no-iss")
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(noIssJwt, List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"okta-beta\"}"))
                .andExpect(status().isCreated());
        verify(trustedIdpService).createTrustedIdp(
                any(), eq(new CallerPrincipal("sub-no-iss", "public", Set.of("awgment-account-admin"), false)));
    }

    private static void bindApproverJwt(String realm, String sub) {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(sub)
                .claim("iss", "http://localhost:8080/realms/" + realm)
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(
                jwt, List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
    }

    private static TrustedIdpResponse response(
            Long id, String alias, String extTid, String claim, boolean enabled, Long version) {
        return new TrustedIdpResponse(id, alias, extTid, claim, enabled, version, Instant.now(), Instant.now());
    }
}
