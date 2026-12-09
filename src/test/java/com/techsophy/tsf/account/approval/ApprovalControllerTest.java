package com.techsophy.tsf.account.approval;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.approval.dto.ApprovalQueueItemResponse;
import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserResponse;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Standalone MockMvc tests for {@link ApprovalController} verifying UC-AUTH-04..06 HTTP contracts,
 * strict Jackson BOPLA unknown-field rejection, query/body validation, and caller resolution.
 */
class ApprovalControllerTest {

    private ApprovalService approvalService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        approvalService = mock(ApprovalService.class);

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

        ProxyFactory proxyFactory = new ProxyFactory(new ApprovalController(approvalService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        ApprovalController validatedController = (ApprovalController) proxyFactory.getProxy();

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
    void getApprovalQueueShouldReturnPaginatedItemsAndValidateQueryParams() throws Exception {
        bindJwtAuth("acme", "approver-sub-1", List.of("awgment-account-admin"));

        ApprovalQueueItemResponse item = new ApprovalQueueItemResponse(
                2001L, "pending.alice", "pending.alice" + "@" + "acme.invalid",
                "Alice", "Pending", "Engineering", IdentitySource.EXTERNAL_IDP, "entra-acme",
                UserStatus.PENDING_APPROVAL, true, false, ProvisioningMode.JIT_PENDING,
                null, 0L, Instant.now(), Instant.now()
        );
        when(approvalService.getApprovalQueue(UserStatus.PENDING_APPROVAL, 0, 20))
                .thenReturn(new PageResponse<>(List.of(item), 0, 20, 1L, 1));
        when(approvalService.getApprovalQueue(UserStatus.REJECTED, 1, 50))
                .thenReturn(new PageResponse<>(List.of(), 1, 50, 0L, 0));

        mockMvc.perform(get("/accounts/v2/users/approvals"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].id").value(2001L))
                .andExpect(jsonPath("$.content[0].emailVerifiedAtStaging").value(true))
                .andExpect(jsonPath("$.content[0].idpVerifiedAtStaging").value(false));

        mockMvc.perform(get("/accounts/v2/users/approvals")
                        .param("status", "REJECTED")
                        .param("page", "1")
                        .param("size", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(1));

        mockMvc.perform(get("/accounts/v2/users/approvals").param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/users/approvals").param("size", "101"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/users/approvals").param("status", "NOT_A_STATUS"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
    }

    @Test
    void approveUserShouldMap200RejectUnknownFieldsAndEnforceValidation() throws Exception {
        bindJwtAuth("acme", "approver-sub-1", List.of("awgment-account-admin"));

        UserResponse expected = new UserResponse(
                2001L, "kc-pending-1", "pending.alice", "pending.alice" + "@" + "acme.invalid",
                "Alice", "Pending", null, "Engineering", "en", null,
                Map.of(), Map.of(), IdentitySource.KEYCLOAK_LOCAL, null,
                ProvisioningMode.JIT_ADMIN_APPROVED, UserStatus.ACTIVE,
                List.of("awgment-user"), null, SyncStatus.SYNCED, 1L, Instant.now(), Instant.now()
        );
        when(approvalService.approveUser(eq(2001L), any(ApproveUserRequest.class), eq(new CallerPrincipal(
                "approver-sub-1", "acme", Set.of("awgment-account-admin"), false))))
                .thenReturn(expected);

        mockMvc.perform(post("/accounts/v2/users/2001/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.syncStatus").value("SYNCED"));

        mockMvc.perform(post("/accounts/v2/users/2001/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"awgment-user\"]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.fieldErrors.version").exists());

        mockMvc.perform(post("/accounts/v2/users/2001/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"status\":\"ACTIVE\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        verify(approvalService).approveUser(eq(2001L), any(ApproveUserRequest.class), eq(new CallerPrincipal(
                "approver-sub-1", "acme", Set.of("awgment-account-admin"), false)));
        verifyNoMoreInteractions(approvalService);
    }

    @Test
    void rejectUserShouldReturn200WhenSynced202WhenDeferredAndRejectInvalidBodies() throws Exception {
        bindJwtAuth("acme", "approver-sub-1", List.of("awgment-account-admin"));

        when(approvalService.rejectUser(eq(2001L), any(RejectUserRequest.class), any()))
                .thenReturn(new ApprovalService.RejectOutcome(
                        true, new RejectUserResponse(2001L, UserStatus.REJECTED, SyncStatus.SYNCED, "Contractor expired")));
        when(approvalService.rejectUser(eq(2002L), any(RejectUserRequest.class), any()))
                .thenReturn(new ApprovalService.RejectOutcome(
                        false, new RejectUserResponse(2002L, UserStatus.REJECTED, SyncStatus.PENDING_SYNC, "KC down")));

        mockMvc.perform(post("/accounts/v2/users/2001/reject")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"reason\":\"Contractor expired\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"))
                .andExpect(jsonPath("$.syncStatus").value("SYNCED"));

        mockMvc.perform(post("/accounts/v2/users/2002/reject")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"reason\":\"KC down\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("REJECTED"))
                .andExpect(jsonPath("$.syncStatus").value("PENDING_SYNC"));

        mockMvc.perform(post("/accounts/v2/users/2001/reject")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"reason\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.fieldErrors.reason").exists());

        mockMvc.perform(post("/accounts/v2/users/2001/reject")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"reason\":\"Bad\",\"approvedById\":1001}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // Non-JWT & fallback context check
        TenantContext.setTenantId("beta");
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(
                        "fallback-admin", "n/a", List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
        when(approvalService.approveUser(eq(2003L), any(), any())).thenReturn(new UserResponse(
                2003L, "kc-3", "bob", "bob" + "@" + "beta.invalid",
                null, null, null, null, "en", null, Map.of(), Map.of(),
                IdentitySource.KEYCLOAK_LOCAL, null, ProvisioningMode.JIT_ADMIN_APPROVED,
                UserStatus.ACTIVE, null, null, SyncStatus.PENDING_SYNC, 1L, Instant.now(), Instant.now()
        ));
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isOk());
        verify(approvalService).approveUser(
                eq(2003L),
                any(),
                eq(new CallerPrincipal("fallback-admin", "beta", Set.of("awgment-account-admin"), false))
        );

        // Blank auth context & null JWT
        TenantContext.clear();
        SecurityContextHolder.clearContext();
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isOk());
        verify(approvalService).approveUser(
                eq(2003L), any(), eq(new CallerPrincipal(null, "public", Set.of(), false)));

        // Blank subject JWT + blank auth name + blank authority + untrusted iss
        Jwt untrustedIssJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(" ")
                .claim("iss", "https://attacker.invalid/realms/acme")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(
                untrustedIssJwt,
                List.of((org.springframework.security.core.GrantedAuthority) () -> " "),
                " "
        ));
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isOk());

        // Invalid tenant realm ("public") + null authorities + null getName
        Jwt publicRealmJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .claim("iss", "http://localhost:8080/realms/public")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(publicRealmJwt, null, null) {
            @Override
            public String getName() {
                return null;
            }
        });
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isOk());

        // No issuer claim + verified service account JWT
        Jwt svcJwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject("svc-sub")
                .claim("client_id", "awgment-service-client")
                .claim("azp", "awgment-service-client")
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(svcJwt, List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isOk());
        verify(approvalService).approveUser(
                eq(2003L), any(), eq(new CallerPrincipal("svc-sub", "public", Set.of("awgment-account-admin"), true)));
    }

    private static void bindJwtAuth(String realm, String sub, List<String> roles) {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(sub)
                .claim("iss", "http://localhost:8080/realms/" + realm)
                .build();
        List<SimpleGrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .toList();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, authorities));
    }
}
