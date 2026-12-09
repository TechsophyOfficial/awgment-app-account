package com.techsophy.tsf.account.keycloak.role;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;
import com.techsophy.tsf.account.keycloak.role.dto.CreateClientRoleRequest;
import com.techsophy.tsf.account.keycloak.role.dto.KeycloakRoleResponse;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserGroupsRequest;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserRolesRequest;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.security.DelegatedActorDetector;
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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class KeycloakRoleControllerTest {

    private KeycloakRoleService roleService;
    private KeycloakUserSyncService userSyncService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        roleService = mock(KeycloakRoleService.class);
        userSyncService = mock(KeycloakUserSyncService.class);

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
                new KeycloakRoleController(roleService, userSyncService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        KeycloakRoleController validatedController = (KeycloakRoleController) proxyFactory.getProxy();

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
    void shouldHandleListRolesCreateRoleUpdateRolesAndUpdateGroupsHttpContracts() throws Exception {
        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));
        CallerPrincipal expectedCaller = new CallerPrincipal("op-sub-1", "acme", Set.of("awgment-account-all"), false);

        KeycloakRoleResponse viewer = new KeycloakRoleResponse(
                "r-1", "viewer", "Viewer", KeycloakRoleScope.CLIENT, "awgment-app-client", false, 3, true);
        when(roleService.listRoles(
                eq(KeycloakRoleScope.CLIENT), eq("awgment-app-client"), eq("view"), eq(0), eq(50), eq(expectedCaller)))
                .thenReturn(new PageResponse<>(List.of(viewer), 0, 50, 1L, 1));

        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .param("scope", "CLIENT")
                        .param("clientName", "awgment-app-client")
                        .param("q", "view"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].name").value("viewer"))
                .andExpect(jsonPath("$.content[0].tier").value(3))
                .andExpect(jsonPath("$.content[0].assignableByCaller").value(true));

        when(roleService.listRoles(isNull(), isNull(), isNull(), eq(0), eq(50), eq(expectedCaller)))
                .thenReturn(new PageResponse<>(List.of(viewer), 0, 50, 1L, 1));
        mockMvc.perform(get("/accounts/v2/keycloak/roles"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.size").value(50));

        KeycloakRoleResponse createdRole = new KeycloakRoleResponse(
                "r-2", "qa-lead", "QA Lead", KeycloakRoleScope.CLIENT, "awgment-app-client", false, 3, true);
        when(roleService.createClientRole(
                eq("awgment-app-client"), any(CreateClientRoleRequest.class), eq(expectedCaller)))
                .thenReturn(createdRole);

        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"qa-lead\",\"description\":\"QA Lead\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("qa-lead"))
                .andExpect(jsonPath("$.composite").value(false));

        UserResponse updatedRolesResp = userResponse(2001L, List.of("editor"), null);
        when(userSyncService.updateUserRoles(
                eq(2001L), any(UpdateUserRolesRequest.class), eq(expectedCaller)))
                .thenReturn(updatedRolesResp);
        mockMvc.perform(put("/accounts/v2/keycloak/users/2001/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":1,\"roles\":[\"editor\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.desiredRoles[0]").value("editor"));

        UserResponse updatedGroupsResp = userResponse(2001L, List.of("editor"), List.of("g-1"));
        when(userSyncService.updateUserGroups(
                eq(2001L), any(UpdateUserGroupsRequest.class), eq(expectedCaller)))
                .thenReturn(updatedGroupsResp);
        mockMvc.perform(put("/accounts/v2/keycloak/users/2001/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":2,\"groups\":[\"g-1\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.desiredGroups[0]").value("g-1"));

        verify(roleService).listRoles(
                eq(KeycloakRoleScope.CLIENT), eq("awgment-app-client"), eq("view"), eq(0), eq(50), eq(expectedCaller));
    }

    @Test
    void shouldRejectInvalidParamsBoplaPayloadsAndPatternViolations() throws Exception {
        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));

        mockMvc.perform(get("/accounts/v2/keycloak/roles").param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/keycloak/roles").param("size", "201"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"bad role with spaces\",\"composite\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"bad role!\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // "." and ".." match the character set but cannot be used as a Keycloak role name in a URL path
        for (String dotsOnly : List.of(".", "..", "...")) {
            mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"name\":\"" + dotsOnly + "\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
        }

        mockMvc.perform(post("/accounts/v2/keycloak/bad$client/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"valid-role\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2001/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":1}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2001/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"groups\":[]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        verifyNoInteractions(roleService, userSyncService);
    }

    private static void bindJwtAuth(String realm, String sub, List<String> roles) {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(sub)
                .claim("iss", "http://localhost:8080/realms/" + realm)
                .build();
        List<SimpleGrantedAuthority> authorities = roles.stream().map(SimpleGrantedAuthority::new).toList();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, authorities));
    }

    private static UserResponse userResponse(Long id, List<String> roles, List<String> groups) {
        return new UserResponse(
                id, "kc-" + id, "alice", "alice" + "@" + "acme.invalid",
                "Alice", "Smith", null, null, "en", null,
                Map.of(), Map.of(), IdentitySource.KEYCLOAK_LOCAL, null,
                ProvisioningMode.DIRECT_OPERATOR, UserStatus.ACTIVE,
                roles, groups, SyncStatus.PENDING_SYNC, 2L, Instant.now(), Instant.now()
        );
    }
}
