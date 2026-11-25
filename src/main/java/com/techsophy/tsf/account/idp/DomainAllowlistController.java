package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.idp.dto.CreateDomainAllowlistRequest;
import com.techsophy.tsf.account.idp.dto.DomainAllowlistResponse;
import com.techsophy.tsf.account.idp.dto.UpdateDomainAllowlistRequest;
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
import jakarta.validation.constraints.Size;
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
 * Tenant Approver Admin REST API for managing trusted-IdP domain allowlist auto-approval policies (UC-AUTH-08).
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/domain-allowlist", produces = MediaType.APPLICATION_JSON_VALUE)
@PreAuthorize("hasAuthority('awgment-account-admin')")
@Tag(name = "Domain Allowlist", description = "Trusted-IdP domain auto-approval policy management (UC-AUTH-08)")
public class DomainAllowlistController {

    private final DomainAllowlistService domainAllowlistService;
    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final String realmIssuerPrefix;

    public DomainAllowlistController(
            DomainAllowlistService domainAllowlistService,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            AwgmentSecurityProperties securityProperties) {
        this.domainAllowlistService = domainAllowlistService;
        this.serviceAccountDetector = serviceAccountDetector;
        this.realmIssuerPrefix = securityProperties.normalizedKeycloakBaseUrl() + "/realms/";
    }

    @GetMapping
    @Operation(summary = "List tenant domain allowlist policies with optional idpAlias filter (UC-AUTH-08)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Paginated domain allowlist entries"),
            @ApiResponse(responseCode = "400", description = "Invalid pagination or filter parameters",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Requires awgment-account-admin authority",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<PageResponse<DomainAllowlistResponse>> listDomainAllowlist(
            @RequestParam(required = false) @Size(max = 100) String idpAlias,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return ResponseEntity.ok(domainAllowlistService.listDomainAllowlist(idpAlias, page, size));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Fetch domain allowlist policy by ID (UC-AUTH-08)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Domain allowlist entry"),
            @ApiResponse(responseCode = "404", description = "Domain allowlist entry not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<DomainAllowlistResponse> getDomainAllowlist(@PathVariable Long id) {
        return ResponseEntity.ok(domainAllowlistService.getDomainAllowlist(id));
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Create a domain allowlist entry bound to an enabled trusted IdP with strictly Tier 3 roles (UC-AUTH-08)")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Domain allowlist entry created"),
            @ApiResponse(responseCode = "400", description = "Validation error or referenced IdP not registered",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "IdP disabled or defaultRoles contains Tier 0/1/2 role",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Duplicate (domainName, idpAlias) entry",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<DomainAllowlistResponse> createDomainAllowlist(
            @Valid @RequestBody CreateDomainAllowlistRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        DomainAllowlistResponse created = domainAllowlistService.createDomainAllowlist(
                request, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix));
        return ResponseEntity
                .created(URI.create("/accounts/v2/domain-allowlist/" + created.id()))
                .body(created);
    }

    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Update auto-approval and strictly Tier 3 default roles on a domain allowlist entry (UC-AUTH-08)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Domain allowlist entry updated"),
            @ApiResponse(responseCode = "400", description = "Validation error or immutable field modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "IdP disabled or defaultRoles contains Tier 0/1/2 role",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Domain allowlist entry not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<DomainAllowlistResponse> updateDomainAllowlist(
            @PathVariable Long id,
            @Valid @RequestBody UpdateDomainAllowlistRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(domainAllowlistService.updateDomainAllowlist(
                id, request, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix)));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Delete a domain allowlist entry (UC-AUTH-08)")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Domain allowlist entry deleted"),
            @ApiResponse(responseCode = "404", description = "Domain allowlist entry not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<Void> deleteDomainAllowlist(
            @PathVariable Long id,
            @AuthenticationPrincipal Jwt jwt) {
        domainAllowlistService.deleteDomainAllowlist(
                id, IdpCallerResolver.resolveCaller(jwt, serviceAccountDetector, realmIssuerPrefix));
        return ResponseEntity.noContent().build();
    }
}
