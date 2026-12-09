package com.techsophy.tsf.account.idp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.idp.dto.CreateDomainAllowlistRequest;
import com.techsophy.tsf.account.idp.dto.DomainAllowlistResponse;
import com.techsophy.tsf.account.idp.dto.UpdateDomainAllowlistRequest;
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

class DomainAllowlistControllerTest {

    private DomainAllowlistService domainAllowlistService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        domainAllowlistService = mock(DomainAllowlistService.class);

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

        ProxyFactory proxyFactory = new ProxyFactory(
                new DomainAllowlistController(domainAllowlistService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        DomainAllowlistController controller = (DomainAllowlistController) proxyFactory.getProxy();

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
    void crudEndpointsShouldMapHttpStatusesHeadersAndFilterParameters() throws Exception {
        bindApproverJwt("acme", "approver-sub-1");

        DomainAllowlistResponse created = new DomainAllowlistResponse(
                4001L, "acme.invalid", "entra-acme", true, List.of("editor"), 0L, Instant.now(), Instant.now());
        when(domainAllowlistService.createDomainAllowlist(
                any(CreateDomainAllowlistRequest.class),
                eq(new CallerPrincipal("approver-sub-1", "acme", Set.of("awgment-account-admin"), false))))
                .thenReturn(created);

        mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"acme.invalid\",\"idpAlias\":\"entra-acme\",\"autoApprove\":true,\"defaultRoles\":[\"editor\"]}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "/accounts/v2/domain-allowlist/4001"))
                .andExpect(jsonPath("$.id").value(4001L))
                .andExpect(jsonPath("$.domainName").value("acme.invalid"))
                .andExpect(jsonPath("$.autoApprove").value(true));

        when(domainAllowlistService.listDomainAllowlist("entra-acme", 0, 20))
                .thenReturn(new PageResponse<>(List.of(created), 0, 20, 1L, 1));
        mockMvc.perform(get("/accounts/v2/domain-allowlist").param("idpAlias", "entra-acme"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].idpAlias").value("entra-acme"));

        when(domainAllowlistService.getDomainAllowlist(4001L)).thenReturn(created);
        mockMvc.perform(get("/accounts/v2/domain-allowlist/4001"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.domainName").value("acme.invalid"));

        DomainAllowlistResponse updated = new DomainAllowlistResponse(
                4001L, "acme.invalid", "entra-acme", false, List.of("viewer"), 1L, Instant.now(), Instant.now());
        when(domainAllowlistService.updateDomainAllowlist(eq(4001L), any(UpdateDomainAllowlistRequest.class), any()))
                .thenReturn(updated);
        mockMvc.perform(put("/accounts/v2/domain-allowlist/4001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"autoApprove\":false,\"defaultRoles\":[\"viewer\"],\"version\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.autoApprove").value(false))
                .andExpect(jsonPath("$.version").value(1L));

        doNothing().when(domainAllowlistService).deleteDomainAllowlist(eq(4001L), any());
        mockMvc.perform(delete("/accounts/v2/domain-allowlist/4001"))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));
        verify(domainAllowlistService).deleteDomainAllowlist(eq(4001L), any());
    }

    @Test
    void shouldRejectImmutableFieldMutationBoplaAndInvalidValidationBounds() throws Exception {
        bindApproverJwt("acme", "approver-sub-1");

        // Attempting to mutate domainName or idpAlias on PUT -> 400 IMMUTABLE_FIELD_MODIFICATION
        mockMvc.perform(put("/accounts/v2/domain-allowlist/4001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"evil.invalid\",\"autoApprove\":true,\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(put("/accounts/v2/domain-allowlist/4001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"other-idp\",\"autoApprove\":true,\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // Invalid POST/PUT & query bounds -> 400 VALIDATION_FAILED
        mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"\",\"idpAlias\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/domain-allowlist").param("size", "101"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
        mockMvc.perform(get("/accounts/v2/domain-allowlist").param("idpAlias", "a".repeat(101)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        verifyNoInteractions(domainAllowlistService);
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
}
