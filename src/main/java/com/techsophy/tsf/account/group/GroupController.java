package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.group.dto.CreateGroupRequest;
import com.techsophy.tsf.account.group.dto.GroupResponse;
import com.techsophy.tsf.account.group.dto.GroupSyncResponse;
import com.techsophy.tsf.account.group.dto.UpdateGroupRequest;
import com.techsophy.tsf.account.group.dto.UpdateGroupRolesRequest;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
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
import java.util.List;

/**
 * Tenant-scoped REST API for unified enterprise group management, bidirectional governance,
 * atomic membership scrubbing on tombstone delete, and Keycloak group sync ({@code UC-GRP-01..06}).
 */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/groups", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Groups", description = "Unified enterprise group CRUD, governed role assignment, and Keycloak sync APIs (UC-GRP-01..06)")
public class GroupController {

    private final GroupService groupService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public GroupController(
            GroupService groupService,
            CallerPrincipalResolver callerPrincipalResolver) {
        this.groupService = groupService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Create an Awgment-managed enterprise group with coalesced Keycloak outbox sync (UC-GRP-01)")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Group created"),
            @ApiResponse(responseCode = "400", description = "Validation error or unknown JSON field",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Duplicate active group name",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<GroupResponse> createGroup(
            @Valid @RequestBody CreateGroupRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        GroupResponse created = groupService.createGroup(request, resolveCaller(jwt));
        return ResponseEntity
                .created(URI.create("/accounts/v2/groups/" + created.id()))
                .body(created);
    }

    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Update group metadata with bidirectional higher-tier member and protected-group checks (UC-GRP-01)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Group updated"),
            @ApiResponse(responseCode = "400", description = "Validation error or immutable field modification",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "RBAC denial, protected group, or higher-tier member affected",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Group not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict or duplicate active name",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<GroupResponse> updateGroup(
            @PathVariable Long id,
            @Valid @RequestBody UpdateGroupRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(groupService.updateGroup(id, request, resolveCaller(jwt)));
    }

    @GetMapping
    @PreAuthorize("hasAnyAuthority('awgment-account-read', 'awgment-account-all', 'awgment-account-admin')")
    @Operation(summary = "Search, filter, batch-lookup, sort, and paginate active enterprise groups (UC-GRP-02)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Paginated active group results"),
            @ApiResponse(responseCode = "400", description = "Invalid filter, pagination, or sort parameter",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<PageResponse<GroupResponse>> listGroups(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) @Size(max = 100) List<Long> ids,
            @RequestParam(required = false) GroupOrigin origin,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(200) int size,
            @RequestParam(defaultValue = "createdAt,desc") @Size(max = 64) String sort) {
        return ResponseEntity.ok(groupService.listGroups(q, ids, origin, page, size, sort));
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('awgment-account-read', 'awgment-account-all', 'awgment-account-admin')")
    @Operation(summary = "Fetch active enterprise group by Snowflake ID enriched with live Keycloak roles (UC-GRP-03)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Group details enriched with live Keycloak roles"),
            @ApiResponse(responseCode = "404", description = "Group not found or tombstoned",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<GroupResponse> getGroup(
            @PathVariable Long id,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(groupService.getGroup(id, resolveCaller(jwt)));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('awgment-account-delete', 'awgment-account-all')")
    @Operation(summary = "Tombstone-delete a leaf enterprise group and atomically scrub desired_groups references (UC-GRP-04)")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Group tombstoned, scrubbed from users, and queued for Keycloak removal"),
            @ApiResponse(responseCode = "403", description = "Protected group, higher-tier member affected, self-action, or role escalation",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Group not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Group has active subgroups in Keycloak or version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<Void> deleteGroup(
            @PathVariable Long id,
            @AuthenticationPrincipal Jwt jwt) {
        groupService.deleteGroup(id, resolveCaller(jwt));
        return ResponseEntity.noContent().build();
    }

    @PutMapping(path = "/{id}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Assign governed roles to a group with bidirectional descendant and member checks (UC-GRP-05)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Group desired roles updated and queued for Keycloak reconciliation"),
            @ApiResponse(responseCode = "400", description = "Unknown/ambiguous role or validation error",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "403", description = "Protected group, higher-tier member affected, self-action, or role escalation",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "404", description = "Group not found",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "409", description = "Optimistic lock version conflict",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<GroupResponse> updateGroupRoles(
            @PathVariable Long id,
            @Valid @RequestBody UpdateGroupRolesRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(groupService.updateGroupRoles(id, request, resolveCaller(jwt)));
    }

    @PostMapping("/sync")
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @Operation(summary = "Import and synchronize Keycloak realm groups while preserving pending/tombstoned rows (UC-GRP-06)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Synchronization summary"),
            @ApiResponse(responseCode = "403", description = "RBAC denial",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class))),
            @ApiResponse(responseCode = "502", description = "Upstream Keycloak error",
                    content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE,
                            schema = @Schema(implementation = ProblemDetail.class)))
    })
    public ResponseEntity<GroupSyncResponse> syncGroups(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(groupService.syncGroups(resolveCaller(jwt)));
    }

    private CallerPrincipal resolveCaller(Jwt jwt) {
        return callerPrincipalResolver.resolveCaller(jwt);
    }
}
