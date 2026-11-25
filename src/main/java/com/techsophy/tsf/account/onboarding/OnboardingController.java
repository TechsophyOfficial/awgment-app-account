package com.techsophy.tsf.account.onboarding;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.onboarding.dto.OnboardingSessionResponse;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Dedicated gateway-reachable JIT onboarding and session bootstrap endpoint ({@code UC-AUTH-02}).
 */
@RestController
@RequestMapping(path = "/accounts/v2/onboarding", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Onboarding", description = "Dedicated JIT user onboarding and session bootstrap API (UC-AUTH-02)")
public class OnboardingController {

    private final OnboardingService onboardingService;
    private final String realmIssuerPrefix;

    public OnboardingController(
            OnboardingService onboardingService,
            AwgmentSecurityProperties securityProperties) {
        this.onboardingService = onboardingService;
        this.realmIssuerPrefix = securityProperties.normalizedKeycloakBaseUrl() + "/realms/";
    }

    @PostMapping("/session")
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Bootstrap and converge a human user's tenant onboarding session (UC-AUTH-02)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User is ACTIVE and synchronized in Keycloak"),
            @ApiResponse(responseCode = "202", description = "User is ACTIVE; Keycloak synchronization is in progress"),
            @ApiResponse(responseCode = "400", description = "Missing/invalid email claim or service-account caller",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Pending approval, rejected, disabled, or IdP trust failure",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Active or disabled user already claims this email",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<OnboardingSessionResponse> bootstrapSession(@AuthenticationPrincipal Jwt jwt) {
        if (jwt == null) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Bearer JWT authentication is required for onboarding.");
        }
        String tenantRealm = resolveTenantRealm(jwt);
        OnboardingService.OnboardingOutcome outcome = onboardingService.bootstrapSession(jwt, tenantRealm);
        if (outcome.synced()) {
            return ResponseEntity.ok(outcome.response());
        }
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(outcome.response());
    }

    private String resolveTenantRealm(Jwt jwt) {
        String contextTenant = TenantContext.getTenantId();
        if (contextTenant != null && !TenantContext.DEFAULT_TENANT.equals(contextTenant)) {
            return contextTenant;
        }
        if (jwt != null) {
            String issuer = jwt.getIssuer() != null
                    ? jwt.getIssuer().toString()
                    : jwt.getClaimAsString(JwtClaimNames.ISS);
            if (issuer != null && issuer.startsWith(realmIssuerPrefix)) {
                String realm = issuer.substring(realmIssuerPrefix.length());
                if (TenantIdValidator.isValid(realm)) {
                    return realm;
                }
            }
        }
        return TenantContext.DEFAULT_TENANT;
    }
}
