package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.security.DelegatedActorDetector;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class UserErasureControllerTest {

    private static final CallerPrincipal ADMIN =
            new CallerPrincipal("admin-sub", "acme", Set.of("awgment-account-admin"), false);

    private UserErasureService service;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        service = mock(UserErasureService.class);
        AwgmentSecurityProperties props = new AwgmentSecurityProperties();
        props.setKeycloakBaseUrl("http://localhost:8080");
        props.setPlatformRealm("platform");
        props.setServiceAccountClients(List.of("awgment-service-client"));
        CallerPrincipalResolver resolver = new CallerPrincipalResolver(
                new ServiceAccountPrincipalDetector(props), new DelegatedActorDetector(props), props);
        mockMvc = MockMvcBuilders.standaloneSetup(new UserErasureController(service, resolver))
                .setControllerAdvice(new GlobalExceptionHandler())
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .build();
        Jwt jwt = Jwt.withTokenValue("tok").header("alg", "RS256").subject("admin-sub")
                .claim("iss", "http://localhost:8080/realms/acme").build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(
                jwt, List.of(new SimpleGrantedAuthority("awgment-account-admin"))));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    void requestReturns202WithTheScheduledDate() throws Exception {
        when(service.requestErasure(eq(7L), eq(ADMIN))).thenReturn(response(UserErasureStatus.SCHEDULED));

        mockMvc.perform(post("/accounts/v2/users/7/erasure"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.userId").value("7"))
                .andExpect(jsonPath("$.requestId").value("99"))
                .andExpect(jsonPath("$.status").value("SCHEDULED"))
                .andExpect(jsonPath("$.scheduledFor").exists());
    }

    @Test
    void cancelReturnsTheCancelledRequest() throws Exception {
        when(service.cancelErasure(eq(7L), eq(ADMIN))).thenReturn(response(UserErasureStatus.CANCELLED));

        mockMvc.perform(delete("/accounts/v2/users/7/erasure"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CANCELLED"));
    }

    @Test
    void statusReturnsTheLatestRequestAndMapsMissingTo404() throws Exception {
        when(service.getErasure(7L)).thenReturn(response(UserErasureStatus.COMPLETED));
        when(service.getErasure(8L)).thenThrow(new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "none"));

        mockMvc.perform(get("/accounts/v2/users/7/erasure"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"));
        mockMvc.perform(get("/accounts/v2/users/8/erasure")).andExpect(status().isNotFound());
    }

    @Test
    void conflictsAreReturnedAs409() throws Exception {
        when(service.requestErasure(eq(7L), eq(ADMIN)))
                .thenThrow(new ApiException(ApiErrorCode.DUPLICATE_RESOURCE, "open"));

        mockMvc.perform(post("/accounts/v2/users/7/erasure")).andExpect(status().isConflict());
    }

    @Test
    void everyEndpointIsAdminOnly() {
        int checked = 0;
        for (Method method : UserErasureController.class.getDeclaredMethods()) {
            if (java.lang.reflect.Modifier.isPublic(method.getModifiers())) {
                PreAuthorize pre = method.getAnnotation(PreAuthorize.class);
                assertThat(pre).as(method.getName()).isNotNull();
                assertThat(pre.value()).isEqualTo("hasAuthority('awgment-account-admin')");
                checked++;
            }
        }
        assertThat(checked).isEqualTo(3);
    }

    @Test
    void idsAreSentAsStringsSoJavaScriptClientsDoNotRoundThem() throws Exception {
        long snowflake = 1583063812118134784L; // above 2^53: a JSON number would be rounded by JavaScript
        when(service.getErasure(7L)).thenReturn(new ErasureRequestResponse(snowflake, snowflake,
                UserErasureStatus.SCHEDULED, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2026-01-31T00:00:00Z"), null, null));

        mockMvc.perform(get("/accounts/v2/users/7/erasure"))
                .andExpect(jsonPath("$.requestId").value("1583063812118134784"))
                .andExpect(jsonPath("$.userId").value("1583063812118134784"));
    }

    private static ErasureRequestResponse response(UserErasureStatus status) {
        return new ErasureRequestResponse(99L, 7L, status, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2026-01-31T00:00:00Z"), null, null);
    }
}
