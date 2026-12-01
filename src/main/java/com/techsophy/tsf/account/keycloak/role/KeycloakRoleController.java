package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;
import com.techsophy.tsf.account.keycloak.role.dto.CreateClientRoleRequest;
import com.techsophy.tsf.account.keycloak.role.dto.KeycloakRoleResponse;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserGroupsRequest;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserRolesRequest;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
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
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tenant-scoped REST API for 4-tier governed Keycloak role discovery, client role creation,
 * user role assignment, and ancestor-checked user group assignment ({@code UC-KC-01..04}).
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/keycloak", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Keycloak Governance", description = "Governed Keycloak roles and user role/group sync APIs (UC-KC-01..04)")
public class KeycloakRoleController {

    private final KeycloakRoleService roleService;
    private final KeycloakUserSyncService userSyncService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public KeycloakRoleController(
            KeycloakRoleService roleService,
            KeycloakUserSyncService userSyncService,
            CallerPrincipalResolver callerPrincipalResolver) {
        this.roleService = roleService;
        this.userSyncService = userSyncService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAnyAuthority('awgment-account-read', 'awgment-account-create-or-update', 'awgment-account-all', 'awgment-account-admin')")
    @Operation(summary = "List realm and manageable client roles annotated with governance tier (UC-KC-01)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Paginated governed role list"),
            @ApiResponse(responseCode = "400", description = "Invalid filter or pagination parameters",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<PageResponse<KeycloakRoleResponse>> listRoles(
            @RequestParam(required = false) KeycloakRoleScope scope,
            @RequestParam(required = false) @Size(max = 100) String clientName,
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "50") @Min(1) @Max(200) int size,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(roleService.listRoles(scope, clientName, q, page, size, resolveCaller(jwt)));
    }

    @PostMapping(path = "/{clientName}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Create a non-composite client role on an allowlisted application client (UC-KC-02)")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Client role created"),
            @ApiResponse(responseCode = "400", description = "Validation error or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Forbidden client or reserved role name",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Keycloak client not found in realm",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Role already exists",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<KeycloakRoleResponse> createClientRole(
            @PathVariable
            @NotBlank(message = "clientName must not be blank")
            @Size(max = 100, message = "clientName must not exceed 100 characters")
            @Pattern(
                    regexp = "^[a-zA-Z0-9._:-]{1,100}$",
                    message = "clientName may only contain letters, digits, '.', '_', ':', or '-'"
            )
            String clientName,
            @Valid @RequestBody CreateClientRoleRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        KeycloakRoleResponse created = roleService.createClientRole(clientName, request, resolveCaller(jwt));
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping(path = "/users/{id}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Assign governed roles to a user with recursive composite closure checks (UC-KC-03)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User desired roles updated and queued for Keycloak sync"),
            @ApiResponse(responseCode = "400", description = "Unknown role, validation error, or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Role escalation, higher-tier target, or self-action forbidden",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "User not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<UserResponse> updateUserRoles(
            @PathVariable Long id,
            @Valid @RequestBody UpdateUserRolesRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(userSyncService.updateUserRoles(id, request, resolveCaller(jwt)));
    }

    @PutMapping(path = "/users/{id}/groups", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Assign groups to a user with ancestor-chain and composite role governance checks (UC-KC-04)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User desired groups updated and queued for Keycloak sync"),
            @ApiResponse(responseCode = "400", description = "Validation error or unknown JSON property",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Role escalation via group/ancestor, higher-tier target, or self-action forbidden",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "User or Keycloak group not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<UserResponse> updateUserGroups(
            @PathVariable Long id,
            @Valid @RequestBody UpdateUserGroupsRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(userSyncService.updateUserGroups(id, request, resolveCaller(jwt)));
    }

    private CallerPrincipal resolveCaller(Jwt jwt) {
        return callerPrincipalResolver.resolveCaller(jwt);
    }
}
