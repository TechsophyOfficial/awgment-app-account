package com.techsophy.tsf.account.actionemail;

import com.techsophy.tsf.account.actionemail.dto.ActionEmailRequest;
import com.techsophy.tsf.account.actionemail.dto.ActionEmailResponse;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tenant-scoped REST API for rate-limited, at-most-once Keycloak action emails
 * ({@code UC-KC-05..07}). Zero plaintext passwords are ever generated, logged, or returned.
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Action Emails", description = "Rate-limited at-most-once Keycloak action email APIs (UC-KC-05..07)")
public class ActionEmailController {

    private final ActionEmailService actionEmailService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public ActionEmailController(
            ActionEmailService actionEmailService,
            CallerPrincipalResolver callerPrincipalResolver) {
        this.actionEmailService = actionEmailService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @PostMapping("/keycloak/users/change-password")
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Queue self-service password change email for active KEYCLOAK_LOCAL user (UC-KC-05)")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Password change action email queued"),
            @ApiResponse(responseCode = "400", description = "External IdP user, service account, or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Account disabled, pending approval, or rejected",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Invalid account state or concurrent modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "429", description = "Per-user cooldown active (Retry-After header set)",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<ActionEmailResponse> requestSelfPasswordChange(
            @Valid @RequestBody(required = false) ActionEmailRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        ActionEmailResponse response = actionEmailService.requestSelfPasswordChange(
                callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @PostMapping("/keycloak/users/{id}/password-reset")
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all', 'awgment-account-admin')")
    @Operation(summary = "Queue administrative password reset email for a KEYCLOAK_LOCAL user (UC-KC-06)")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Password reset action email queued"),
            @ApiResponse(responseCode = "400", description = "External IdP user or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial, system user, or higher-tier target forbidden",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Target user not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Target user is not ACTIVE or concurrent modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "429", description = "Per-user cooldown active (Retry-After header set)",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<ActionEmailResponse> requestPasswordReset(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ActionEmailRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        ActionEmailResponse response = actionEmailService.requestPasswordReset(
                id, callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @PostMapping("/users/{id}/resend-invite")
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all', 'awgment-account-admin')")
    @Operation(summary = "Resend initial password & email verification invite for a KEYCLOAK_LOCAL user (UC-KC-07)")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Invite action email queued"),
            @ApiResponse(responseCode = "400", description = "External IdP user or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial, system user, or higher-tier target forbidden",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Target user not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Target user is not ACTIVE or concurrent modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "429", description = "Per-user cooldown active (Retry-After header set)",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<ActionEmailResponse> resendInvite(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ActionEmailRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        ActionEmailResponse response = actionEmailService.resendInvite(
                id, callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }
}
