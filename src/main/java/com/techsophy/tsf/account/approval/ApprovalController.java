package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.approval.dto.ApprovalQueueItemResponse;
import com.techsophy.tsf.account.approval.dto.ApproveUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserRequest;
import com.techsophy.tsf.account.approval.dto.RejectUserResponse;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Tenant Approver Admin REST API for onboarding approval queue inspection and attested
 * approve/reject decisions ({@code UC-AUTH-04..06}). Strictly isolated to {@code awgment-account-admin}.
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/users", produces = MediaType.APPLICATION_JSON_VALUE)
@PreAuthorize("hasAuthority('awgment-account-admin')")
@Tag(name = "Approvals", description = "Onboarding approval queue and attested user approval/rejection APIs (UC-AUTH-04..06)")
public class ApprovalController {

    private final ApprovalService approvalService;
    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final String realmIssuerPrefix;

    public ApprovalController(
            ApprovalService approvalService,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            AwgmentSecurityProperties securityProperties) {
        this.approvalService = approvalService;
        this.serviceAccountDetector = serviceAccountDetector;
        this.realmIssuerPrefix = securityProperties.normalizedKeycloakBaseUrl() + "/realms/";
    }

    @GetMapping("/approvals")
    @Operation(summary = "View paginated onboarding approval queue with staging verification signals (UC-AUTH-04)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Paginated approval queue"),
            @ApiResponse(responseCode = "400", description = "Invalid status filter or pagination parameter",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Requires awgment-account-admin authority",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<PageResponse<ApprovalQueueItemResponse>> getApprovalQueue(
            @RequestParam(defaultValue = "PENDING_APPROVAL") UserStatus status,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return ResponseEntity.ok(approvalService.getApprovalQueue(status, page, size));
    }

    @PostMapping(path = "/{id}/approve", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Approve a pending or rejected user with identity-verification attestation and Tier 3 roles (UC-AUTH-05)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User approved and queued/synced to Keycloak"),
            @ApiResponse(responseCode = "400", description = "Validation error, unverified attestation required, or immutable field modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial, self-approval, revoked IdP trust, or Tier 0/1/2 role escalation",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "User not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock conflict, invalid state transition, or email already claimed",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<UserResponse> approveUser(
            @PathVariable Long id,
            @Valid @RequestBody ApproveUserRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(approvalService.approveUser(id, request, resolveCaller(jwt)));
    }

    @PostMapping(path = "/{id}/reject", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Reject a pending user with synchronous-first Keycloak session revocation (UC-AUTH-06)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User rejected and revoked synchronously in Keycloak"),
            @ApiResponse(responseCode = "202", description = "User rejected in PostgreSQL; Keycloak revocation deferred to outbox",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = RejectUserResponse.class))),
            @ApiResponse(responseCode = "400", description = "Validation error or immutable field modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial or self-rejection attempt",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "User not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock conflict or user not in PENDING_APPROVAL state",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<RejectUserResponse> rejectUser(
            @PathVariable Long id,
            @Valid @RequestBody RejectUserRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        ApprovalService.RejectOutcome outcome = approvalService.rejectUser(id, request, resolveCaller(jwt));
        if (outcome.revokedSynchronously()) {
            return ResponseEntity.ok(outcome.response());
        }
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(outcome.response());
    }

    private CallerPrincipal resolveCaller(Jwt jwt) {
        String subject = resolveSubject(jwt);
        String tenantRealm = resolveTenantRealm(jwt);
        Set<String> roles = resolveDirectRoles();
        boolean verifiedService = serviceAccountDetector.isVerifiedServiceAccount(jwt);
        return new CallerPrincipal(subject, tenantRealm, roles, verifiedService);
    }

    private static String resolveSubject(Jwt jwt) {
        if (jwt != null && jwt.getSubject() != null && !jwt.getSubject().isBlank()) {
            return jwt.getSubject().trim();
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getName() != null && !auth.getName().isBlank()) {
            return auth.getName().trim();
        }
        return null;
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

    private static Set<String> resolveDirectRoles() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || auth.getAuthorities() == null) {
            return Set.of();
        }
        Set<String> roles = new LinkedHashSet<>();
        for (GrantedAuthority authority : auth.getAuthorities()) {
            if (authority != null && authority.getAuthority() != null && !authority.getAuthority().isBlank()) {
                roles.add(authority.getAuthority());
            }
        }
        return Set.copyOf(roles);
    }
}
