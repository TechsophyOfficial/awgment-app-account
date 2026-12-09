package com.techsophy.tsf.account.group;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.group.dto.CreateGroupRequest;
import com.techsophy.tsf.account.group.dto.GroupResponse;
import com.techsophy.tsf.account.group.dto.GroupSyncResponse;
import com.techsophy.tsf.account.group.dto.UpdateGroupRequest;
import com.techsophy.tsf.account.group.dto.UpdateGroupRolesRequest;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.security.DelegatedActorDetector;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Standalone MockMvc unit tests for GroupController covering UC-GRP-01..06
 * HTTP contracts, strict Jackson BOPLA rejection, parameter validation, and CallerPrincipal resolution.
 */
class GroupControllerTest {

    private GroupService groupService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        groupService = mock(GroupService.class);

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        secProps.setPlatformRealm("platform");
        secProps.setServiceAccountClients(List.of("awgment-service-client"));
        CallerPrincipalResolver callerResolver = new CallerPrincipalResolver(
                new ServiceAccountPrincipalDetector(secProps), new DelegatedActorDetector(secProps), secProps);

        ObjectMapper strictMapper = Jackson2ObjectMapperBuilder.json()
                .failOnUnknownProperties(true)
                .build();
        LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();

        ProxyFactory proxyFactory = new ProxyFactory(new GroupController(groupService, callerResolver));
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAdvice(new MethodValidationInterceptor(validator.getValidator()));
        GroupController validatedController = (GroupController) proxyFactory.getProxy();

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
    void createUpdateListGetDeleteRolesAndSyncShouldMapAllRoutesAndPayloads() throws Exception {
        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));
        CallerPrincipal expectedCaller = new CallerPrincipal(
                "op-sub-1", "acme", Set.of("awgment-account-all"), false);

        GroupResponse created = sampleResponse(6001L, "Engineering", null, SyncStatus.PENDING_SYNC, 0L);
        when(groupService.createGroup(any(CreateGroupRequest.class), eq(expectedCaller))).thenReturn(created);

        mockMvc.perform(post("/accounts/v2/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Engineering\",\"description\":\"Core engineering\"}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "/accounts/v2/groups/6001"))
                .andExpect(jsonPath("$.id").value("6001"))
                .andExpect(jsonPath("$.name").value("Engineering"))
                .andExpect(jsonPath("$.origin").value("AWGMENT_MANAGED"))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.syncStatus").value("PENDING_SYNC"));

        GroupResponse updated = sampleResponse(6001L, "Platform Eng", null, SyncStatus.PENDING_SYNC, 1L);
        when(groupService.updateGroup(eq(6001L), any(UpdateGroupRequest.class), eq(expectedCaller)))
                .thenReturn(updated);

        mockMvc.perform(put("/accounts/v2/groups/6001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Platform Eng\",\"description\":\"Platform team\",\"version\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("6001"))
                .andExpect(jsonPath("$.name").value("Platform Eng"))
                .andExpect(jsonPath("$.version").value(1L));

        when(groupService.listGroups(
                eq("plat"), eq(List.of(6001L, 6002L)), eq(GroupOrigin.AWGMENT_MANAGED),
                eq(0), eq(20), eq("createdAt,desc")))
                .thenReturn(new PageResponse<>(List.of(updated), 0, 20, 1L, 1));

        mockMvc.perform(get("/accounts/v2/groups")
                        .param("q", "plat")
                        .param("ids", "6001", "6002")
                        .param("origin", "AWGMENT_MANAGED"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].id").value("6001"))
                .andExpect(jsonPath("$.totalElements").value(1L));

        GroupResponse fetched = sampleResponse(6001L, "Platform Eng", List.of("viewer"), SyncStatus.SYNCED, 1L);
        when(groupService.getGroup(6001L, expectedCaller)).thenReturn(fetched);

        mockMvc.perform(get("/accounts/v2/groups/6001"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.liveRoles[0]").value("viewer"))
                .andExpect(jsonPath("$.syncStatus").value("SYNCED"));

        GroupResponse rolesUpdated = sampleResponse(6001L, "Platform Eng", null, SyncStatus.PENDING_SYNC, 2L);
        when(groupService.updateGroupRoles(eq(6001L), any(UpdateGroupRolesRequest.class), eq(expectedCaller)))
                .thenReturn(rolesUpdated);

        mockMvc.perform(put("/accounts/v2/groups/6001/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":1,\"roles\":[\"editor\",\"viewer\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(2L));

        when(groupService.syncGroups(expectedCaller)).thenReturn(new GroupSyncResponse(2, 1, 1, 0, 4));

        mockMvc.perform(post("/accounts/v2/groups/sync"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created").value(2))
                .andExpect(jsonPath("$.updated").value(1))
                .andExpect(jsonPath("$.skippedPendingSync").value(1))
                .andExpect(jsonPath("$.total").value(4));

        doNothing().when(groupService).deleteGroup(6001L, expectedCaller);

        mockMvc.perform(delete("/accounts/v2/groups/6001"))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));

        verify(groupService).deleteGroup(6001L, expectedCaller);
    }

    @Test
    void shouldRejectInvalidInputsUnknownBoplaFieldsAndPaginationBounds() throws Exception {
        bindJwtAuth("acme", "op-sub-1", List.of("awgment-account-all"));

        // Blank name / invalid slash / oversized description
        mockMvc.perform(post("/accounts/v2/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.fieldErrors.name").exists());

        mockMvc.perform(post("/accounts/v2/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"parent/child\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // BOPLA unknown / immutable fields
        mockMvc.perform(post("/accounts/v2/groups")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Eng\",\"protectedGroup\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(put("/accounts/v2/groups/6001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Eng\",\"version\":0,\"origin\":\"KEYCLOAK_IMPORTED\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(put("/accounts/v2/groups/6001/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"],\"protectedGroup\":false}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // Missing version / null roles
        mockMvc.perform(put("/accounts/v2/groups/6001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Eng\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(put("/accounts/v2/groups/6001/roles")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // Pagination / query bounds
        mockMvc.perform(get("/accounts/v2/groups").param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/groups").param("size", "201"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(get("/accounts/v2/groups").param("q", "a".repeat(101)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        StringBuilder tooManyIds = new StringBuilder();
        for (int i = 1; i <= 101; i++) {
            if (!tooManyIds.isEmpty()) {
                tooManyIds.append(',');
            }
            tooManyIds.append(i);
        }
        mockMvc.perform(get("/accounts/v2/groups").param("ids", tooManyIds.toString()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        verifyNoInteractions(groupService);
    }

    private static GroupResponse sampleResponse(
            Long id, String name, List<String> liveRoles, SyncStatus syncStatus, Long version) {
        return new GroupResponse(
                id,
                name,
                "Core engineering",
                "kc-grp-" + id,
                GroupOrigin.AWGMENT_MANAGED,
                false,
                GroupStatus.ACTIVE,
                List.of("editor", "viewer"),
                liveRoles,
                syncStatus,
                version,
                Instant.now(),
                Instant.now()
        );
    }

    private static void bindJwtAuth(String realm, String sub, List<String> roles) {
        TenantContext.setTenantId(realm);
        Jwt jwt = Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .subject(sub)
                .issuer("http://localhost:8080/realms/" + realm)
                .claim("resource_access", Map.of("awgment-account", Map.of("roles", roles)))
                .build();
        List<SimpleGrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .toList();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, authorities));
    }
}
