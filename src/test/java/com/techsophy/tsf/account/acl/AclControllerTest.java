package com.techsophy.tsf.account.acl;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.acl.dto.AclDecision;
import com.techsophy.tsf.account.acl.dto.AclEvaluationResponse;
import com.techsophy.tsf.account.acl.dto.AclResponse;
import com.techsophy.tsf.account.acl.dto.CreateAclRequest;
import com.techsophy.tsf.account.acl.dto.UpdateAclRequest;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.security.DelegatedActorDetector;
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
import java.util.Map;
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Standalone MockMvc tests for the ACL HTTP contract (UC-ACL-01..06), strict JSON and validation. */
class AclControllerTest {

    private AclService aclService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        aclService = mock(AclService.class);

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        secProps.setPlatformRealm("platform");
        secProps.setServiceAccountClients(List.of("awgment-service-client"));
        CallerPrincipalResolver resolver = new CallerPrincipalResolver(
                new ServiceAccountPrincipalDetector(secProps), new DelegatedActorDetector(secProps), secProps);

        ObjectMapper strictMapper = Jackson2ObjectMapperBuilder.json().failOnUnknownProperties(true).build();
        LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();

        ProxyFactory proxy = new ProxyFactory(new AclController(aclService, resolver));
        proxy.setProxyTargetClass(true);
        proxy.addAdvice(new MethodValidationInterceptor(validator.getValidator()));

        mockMvc = MockMvcBuilders.standaloneSetup((AclController) proxy.getProxy())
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

    private static void bindJwt(String realm, String sub, List<String> roles) {
        TenantContext.setTenantId(realm);
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject(sub)
                .issuer("http://localhost:8080/realms/" + realm).build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt,
                roles.stream().map(SimpleGrantedAuthority::new).toList()));
    }

    private static AclResponse sample(long id, long version) {
        return new AclResponse(id, "Payroll", null, Map.of(), List.of(), List.of(), List.of(), version,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-01T00:00:00Z"));
    }

    private static final String BODY = """
            {"name":"Payroll","allowedContextKeys":{"region":"STRING"},
             "read":[{"decision":"allow","ruleType":"ROLES","data":["viewer"],"additionalDetails":{"a":"<request.username>"}}],
             "update":[],"delete":[]}""";

    @Test
    void createUpdateGetListDeleteMapRoutesPayloadsAndStringIds() throws Exception {
        bindJwt("acme", "admin-sub", List.of("awgment-acl-create-or-update"));
        CallerPrincipal caller = new CallerPrincipal("admin-sub", "acme", Set.of("awgment-acl-create-or-update"), false);

        when(aclService.createAcl(any(CreateAclRequest.class), eq(caller))).thenReturn(sample(9001L, 0));
        mockMvc.perform(post("/accounts/v2/acl").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "/accounts/v2/acl/9001"))
                .andExpect(jsonPath("$.id").value("9001"))
                .andExpect(jsonPath("$.version").value(0));

        when(aclService.updateAcl(eq(9001L), any(UpdateAclRequest.class), eq(caller))).thenReturn(sample(9001L, 1));
        mockMvc.perform(put("/accounts/v2/acl/9001").contentType(MediaType.APPLICATION_JSON)
                        .content(BODY.replace("{\"name\"", "{\"version\":0,\"name\"")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.version").value(1));

        when(aclService.getAcl(9001L)).thenReturn(sample(9001L, 1));
        mockMvc.perform(get("/accounts/v2/acl/9001"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.name").value("Payroll"));

        when(aclService.listAcls("pay", 0, 20, "createdAt,desc"))
                .thenReturn(new PageResponse<>(List.of(sample(9001L, 1)), 0, 20, 1L, 1));
        mockMvc.perform(get("/accounts/v2/acl").param("q", "pay"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.content[0].id").value("9001"));

        doNothing().when(aclService).deleteAcl(9001L, caller);
        mockMvc.perform(delete("/accounts/v2/acl/9001")).andExpect(status().isNoContent());
        verify(aclService).deleteAcl(9001L, caller);
    }

    @Test
    void evaluateAndDelegatedEvaluateMapBodiesAndCallers() throws Exception {
        bindJwt("acme", "svc-sub", List.of("awgment-acl-evaluate-delegated"));
        AclEvaluationResponse response = new AclEvaluationResponse(9001L, "Payroll",
                AclDecision.of("allow", Map.of("roles", List.of("viewer"))), AclDecision.undefined(),
                AclDecision.failClosedDeny());

        when(aclService.evaluate(eq(9001L), isNull(), any(CallerPrincipal.class))).thenReturn(response);
        mockMvc.perform(post("/accounts/v2/acl/9001/evaluate").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("9001"))
                .andExpect(jsonPath("$.read.decision").value("allow"))
                .andExpect(jsonPath("$.read.effectiveAllowed").value(true))
                .andExpect(jsonPath("$.read.additionalDetails.roles[0]").value("viewer"))
                .andExpect(jsonPath("$.update.decision").value("undefined"))
                .andExpect(jsonPath("$.update.effectiveAllowed").value(false))
                .andExpect(jsonPath("$.delete.decision").value("deny"));

        when(aclService.evaluate(eq(9001L), eq(Map.of("region", "eu")), any(CallerPrincipal.class)))
                .thenReturn(response);
        mockMvc.perform(post("/accounts/v2/acl/9001/evaluate").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"context\":{\"region\":\"eu\"}}"))
                .andExpect(status().isOk());

        when(aclService.evaluateForSubject(eq(9001L), eq(77L), eq(Map.of("region", "us")), any(CallerPrincipal.class)))
                .thenReturn(response);
        mockMvc.perform(post("/accounts/v2/acl/9001/evaluate-for-subject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subjectUserId\":77,\"context\":{\"region\":\"us\"}}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.name").value("Payroll"));

        // an act token names no subject: the body may leave subjectUserId out
        when(aclService.evaluateForSubject(eq(9001L), isNull(), isNull(), any(CallerPrincipal.class)))
                .thenReturn(response);
        mockMvc.perform(post("/accounts/v2/acl/9001/evaluate-for-subject").contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk());
    }

    @Test
    void invalidPayloadsAreRejectedBeforeReachingTheService() throws Exception {
        bindJwt("acme", "admin-sub", List.of("awgment-acl-create-or-update"));
        // missing required lists / blank name / unknown (mass-assignment) fields / bad enum / bad version
        for (String bad : List.of(
                "{\"name\":\"x\",\"update\":[],\"delete\":[]}",
                "{\"name\":\" \",\"read\":[],\"update\":[],\"delete\":[]}",
                "{\"name\":\"x\",\"read\":[],\"update\":[],\"delete\":[],\"id\":5}",
                "{\"name\":\"x\",\"read\":[{\"decision\":\"allow\",\"ruleType\":\"EVERYONE\"}],\"update\":[],\"delete\":[]}",
                "{\"name\":\"x\",\"allowedContextKeys\":{\"k\":\"OBJECT\"},\"read\":[],\"update\":[],\"delete\":[]}",
                "{\"name\":\"x\",\"read\":[{\"ruleType\":\"ALL\"}],\"update\":[],\"delete\":[]}",
                "not json")) {
            mockMvc.perform(post("/accounts/v2/acl").contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isBadRequest());
        }
        mockMvc.perform(put("/accounts/v2/acl/1").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isBadRequest());   // version is required on update
        mockMvc.perform(post("/accounts/v2/acl/1/evaluate-for-subject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subjectUserId\":\"abc\"}"))
                .andExpect(status().isBadRequest());   // subjectUserId must be a number (the service enforces "required")
        mockMvc.perform(get("/accounts/v2/acl").param("size", "201")).andExpect(status().isBadRequest());
        mockMvc.perform(get("/accounts/v2/acl").param("page", "-1")).andExpect(status().isBadRequest());
        mockMvc.perform(get("/accounts/v2/acl/notanumber")).andExpect(status().isBadRequest());
        verifyNoInteractions(aclService);
    }
}
