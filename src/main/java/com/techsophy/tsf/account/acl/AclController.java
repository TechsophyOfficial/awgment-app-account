package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.acl.dto.AclEvaluationRequest;
import com.techsophy.tsf.account.acl.dto.AclEvaluationResponse;
import com.techsophy.tsf.account.acl.dto.AclResponse;
import com.techsophy.tsf.account.acl.dto.CreateAclRequest;
import com.techsophy.tsf.account.acl.dto.DelegatedAclEvaluationRequest;
import com.techsophy.tsf.account.acl.dto.UpdateAclRequest;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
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

/** Tenant-scoped fine-grained ACL administration and evaluation API ({@code UC-ACL-01..06}). */
@Validated
@RestController
@RequestMapping(path = "/accounts/v2/acl", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "ACL", description = "Fine-grained access control lists: CRUD, direct and delegated evaluation (UC-ACL-01..06)")
public class AclController {

    private final AclService aclService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public AclController(AclService aclService, CallerPrincipalResolver callerPrincipalResolver) {
        this.aclService = aclService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('awgment-acl-create-or-update')")
    @Operation(summary = "Create an ACL with ordered read/update/delete rules and a context schema (UC-ACL-01)")
    public ResponseEntity<AclResponse> create(
            @Valid @RequestBody CreateAclRequest request, @AuthenticationPrincipal Jwt jwt) {
        AclResponse created = aclService.createAcl(request, caller(jwt));
        return ResponseEntity.created(URI.create("/accounts/v2/acl/" + created.id())).body(created);
    }

    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('awgment-acl-create-or-update')")
    @Operation(summary = "Replace an ACL definition with optimistic locking (UC-ACL-02)")
    public ResponseEntity<AclResponse> update(
            @PathVariable Long id, @Valid @RequestBody UpdateAclRequest request, @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(aclService.updateAcl(id, request, caller(jwt)));
    }

    @GetMapping
    @PreAuthorize("hasAnyAuthority('awgment-acl-read', 'awgment-acl-create-or-update')")
    @Operation(summary = "Search and paginate ACLs by name prefix (UC-ACL-03)")
    public ResponseEntity<PageResponse<AclResponse>> list(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(200) int size,
            @RequestParam(defaultValue = "createdAt,desc") @Size(max = 64) String sort) {
        return ResponseEntity.ok(aclService.listAcls(q, page, size, sort));
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('awgment-acl-read', 'awgment-acl-create-or-update')")
    @Operation(summary = "Get an ACL by id (UC-ACL-03)")
    public ResponseEntity<AclResponse> get(@PathVariable Long id) {
        return ResponseEntity.ok(aclService.getAcl(id));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('awgment-acl-create-or-update')")
    @Operation(summary = "Delete an ACL (UC-ACL-04)")
    public ResponseEntity<Void> delete(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        aclService.deleteAcl(id, caller(jwt));
        return ResponseEntity.noContent().build();
    }

    @PostMapping(path = "/{id}/evaluate", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Evaluate an ACL for the caller's own principal (UC-ACL-05)")
    public ResponseEntity<AclEvaluationResponse> evaluate(
            @PathVariable Long id,
            @RequestBody(required = false) AclEvaluationRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(aclService.evaluate(id, request == null ? null : request.context(), caller(jwt)));
    }

    @PostMapping(path = "/{id}/evaluate-for-subject", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Delegated on-behalf-of ACL evaluation for a subject user (UC-ACL-06): by a service account "
            + "holding awgment-acl-evaluate-delegated, or with an allowlisted service client's RFC 8693 act token")
    public ResponseEntity<AclEvaluationResponse> evaluateForSubject(
            @PathVariable Long id,
            @Valid @RequestBody DelegatedAclEvaluationRequest request,
            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(aclService.evaluateForSubject(
                id, request.subjectUserId(), request.context(), caller(jwt)));
    }

    private CallerPrincipal caller(Jwt jwt) {
        return callerPrincipalResolver.resolveCaller(jwt);
    }
}
