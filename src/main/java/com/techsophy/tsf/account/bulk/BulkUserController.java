package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.bulk.dto.BulkBatchStatusResponse;
import com.techsophy.tsf.account.bulk.dto.BulkUserResponse;
import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.net.URI;

@Validated
@RestController
@RequestMapping(path = "/accounts/v2/bulk-users", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Bulk users", description = "Bulk user onboarding (UC-BULK-01..04)")
public class BulkUserController {

    private static final String READ =
            "hasAnyAuthority('awgment-account-read', 'awgment-account-all', 'awgment-account-admin')";

    private final BulkUserService bulkUserService;

    private final BulkUploadService bulkUploadService;
    private final BulkRetryService bulkRetryService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public BulkUserController(BulkUserService bulkUserService, BulkUploadService bulkUploadService,
                              CallerPrincipalResolver callerPrincipalResolver,
                              BulkRetryService bulkRetryService) {
        this.bulkRetryService = bulkRetryService;
        this.bulkUserService = bulkUserService;
        this.bulkUploadService = bulkUploadService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @PostMapping(path = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Accepted"),
            @ApiResponse(responseCode = "400", description = "Invalid CSV upload"),
            @ApiResponse(responseCode = "413", description = "File too large"),
            @ApiResponse(responseCode = "502", description = "Keycloak unavailable"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid token"),
            @ApiResponse(responseCode = "403", description = "Caller lacks the required role")})
    @Operation(summary = "Upload a CSV of users; rejected rows are listed with reasons (UC-BULK-01)")
    public ResponseEntity<BulkBatchStatusResponse> upload(
            @RequestPart("file") MultipartFile file, @AuthenticationPrincipal Jwt jwt) throws IOException {
        Long documentId = bulkUploadService.upload(
                file.getOriginalFilename(), file.getBytes(), callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.accepted()
                .location(URI.create("/accounts/v2/bulk-users/" + documentId + "/status"))
                .body(bulkUserService.getStatus(documentId));
    }

    @PostMapping("/{documentId}/retry-failed")
    @PreAuthorize("hasAnyAuthority('awgment-account-create-or-update', 'awgment-account-all')")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Re-queued"),
            @ApiResponse(responseCode = "404", description = "Upload not found"),
            @ApiResponse(responseCode = "409", description = "Nothing to retry"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid token"),
            @ApiResponse(responseCode = "403", description = "Caller lacks the required role")})
    @Operation(summary = "Re-queue failed and cancelled rows under the calling operator (UC-BULK-04)")
    public ResponseEntity<BulkBatchStatusResponse> retryFailed(
            @PathVariable Long documentId, @AuthenticationPrincipal Jwt jwt) {
        bulkRetryService.retry(documentId, callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.accepted().body(bulkUserService.getStatus(documentId));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('awgment-account-delete', 'awgment-account-all')")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Deleted"),
            @ApiResponse(responseCode = "404", description = "Row not found"),
            @ApiResponse(responseCode = "409", description = "Row is processing or completed"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid token"),
            @ApiResponse(responseCode = "403", description = "Caller lacks the required role")})
    @Operation(summary = "Delete one staging row (UC-BULK-03)")
    public ResponseEntity<Void> delete(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        bulkUserService.deleteRow(id, callerPrincipalResolver.resolveCaller(jwt));
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/{documentId}/status")
    @PreAuthorize(READ)
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Progress"),
            @ApiResponse(responseCode = "404", description = "Upload not found"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid token"),
            @ApiResponse(responseCode = "403", description = "Caller lacks the required role")})
    @Operation(summary = "Progress of one upload, with failed rows and reasons (UC-BULK-02)")
    public ResponseEntity<BulkBatchStatusResponse> status(@PathVariable Long documentId) {
        return ResponseEntity.ok(bulkUserService.getStatus(documentId));
    }

    @GetMapping
    @PreAuthorize(READ)
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Rows"),
            @ApiResponse(responseCode = "400", description = "Invalid paging or status"),
            @ApiResponse(responseCode = "404", description = "Upload not found"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid token"),
            @ApiResponse(responseCode = "403", description = "Caller lacks the required role")})
    @Operation(summary = "Paginated rows of one upload (UC-BULK-02)")
    public ResponseEntity<PageResponse<BulkUserResponse>> list(
            @RequestParam Long documentId,
            @RequestParam(required = false) BulkRowStatus status,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(200) int size) {
        return ResponseEntity.ok(bulkUserService.listRows(documentId, status, page, size));
    }
}
