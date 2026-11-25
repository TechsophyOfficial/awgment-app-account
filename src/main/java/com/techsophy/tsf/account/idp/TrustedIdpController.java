package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.idp.dto.CreateTrustedIdpRequest;
import com.techsophy.tsf.account.idp.dto.TrustedIdpResponse;
import com.techsophy.tsf.account.idp.dto.UpdateTrustedIdpRequest;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;

/**
 * Tenant Approver Admin REST API for managing trusted enterprise identity provider pins (UC-AUTH-07).
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/trusted-idps", produces = MediaType.APPLICATION_JSON_VALUE)
@PreAuthorize("hasAuthority('awgment-account-admin')")
@Tag(name = "Trusted IdPs", description = "Tenant trusted enterprise identity provider pin management (UC-AUTH-07)")
public class TrustedIdpController {

    private final TrustedIdpService trustedIdpService;
    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final String realmIssuerPrefix;

    public TrustedIdpController(
            TrustedIdpService trustedIdpService,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            AwgmentSecurityProperties securityProperties) {
        this.trustedIdpService = trustedIdpService;
        this.serviceAccountDetector = serviceAccountDetector;
        this.realmIssuerPrefix = securityProperties.normalizedKeycloakBaseUrl() + "/realms/";
    }

    @GetMapping
    @Operation(summary = "List tenant trusted identity provider configurations (UC-AUTH-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Paginated trusted IdPs"),
            @ApiResponse(responseCode = "400", description = "Invalid pagination parameters",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Requires awgment-account-admin authority",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<PageResponse<TrustedIdpResponse>> listTrustedIdps(
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return ResponseEntity.ok(trustedIdpService.listTrustedIdps(page, size));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Fetch trusted identity provider configuration by ID (UC-AUTH-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Trusted IdP configuration"),
            @ApiResponse(responseCode = "404", description = "Trusted IdP not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<TrustedIdpResponse> getTrustedIdp(@PathVariable Long id) {
        return ResponseEntity.ok(trustedIdpService.getTrustedIdp(id));
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Register a trusted enterprise identity provider pin verified against Keycloak (UC-AUTH-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Trusted IdP registered"),
            @ApiResponse(responseCode = "400", description = "Validation error or IdP absent in Keycloak realm",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Trusted IdP alias already exists",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "502", description = "Upstream Keycloak verification error",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<TrustedIdpResponse> createTrustedIdp(
            @Valid @RequestBody CreateTrustedIdpRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        TrustedIdpResponse created = trustedIdpService.createTrustedIdp(
                request, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix));
        return ResponseEntity
                .created(URI.create("/accounts/v2/trusted-idps/" + created.id()))
                .body(created);
    }

    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Update or revoke trust for a registered enterprise identity provider (UC-AUTH-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Trusted IdP updated"),
            @ApiResponse(responseCode = "400", description = "Validation error or immutable field modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Trusted IdP not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<TrustedIdpResponse> updateTrustedIdp(
            @PathVariable Long id,
            @Valid @RequestBody UpdateTrustedIdpRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(trustedIdpService.updateTrustedIdp(
                id, request, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix)));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Delete an unreferenced trusted identity provider configuration (UC-AUTH-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Trusted IdP deleted"),
            @ApiResponse(responseCode = "404", description = "Trusted IdP not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Trusted IdP still referenced by domain allowlist policies",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<Void> deleteTrustedIdp(
            @PathVariable Long id,
            @AuthenticationPrincipal Jwt jwt) {
        trustedIdpService.deleteTrustedIdp(
                id, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix));
        return ResponseEntity.noContent().build();
    }
}
