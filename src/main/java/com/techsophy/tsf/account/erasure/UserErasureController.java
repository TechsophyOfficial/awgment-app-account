package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.security.CallerPrincipalResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Admin-only right-to-erasure API (DPDPA / GDPR). */
@RestController
@RequestMapping(path = "/accounts/v2/users/{id}/erasure", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "User erasure", description = "Right to erasure with a cooling-off period (admin only)")
public class UserErasureController {

    private final UserErasureService erasureService;
    private final CallerPrincipalResolver callerPrincipalResolver;

    public UserErasureController(UserErasureService erasureService, CallerPrincipalResolver callerPrincipalResolver) {
        this.erasureService = erasureService;
        this.callerPrincipalResolver = callerPrincipalResolver;
    }

    @PostMapping
    @PreAuthorize("hasAuthority('awgment-account-admin')")
    @Operation(summary = "Disable the user and schedule erasure after the cooling-off period")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Erasure scheduled; the user is disabled now"),
            @ApiResponse(responseCode = "403", description = "Not an admin, self action, or higher-tier target"),
            @ApiResponse(responseCode = "404", description = "User not found"),
            @ApiResponse(responseCode = "409", description = "An erasure request is already open")
    })
    public ResponseEntity<ErasureRequestResponse> request(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(erasureService.requestErasure(id, callerPrincipalResolver.resolveCaller(jwt)));
    }

    @DeleteMapping
    @PreAuthorize("hasAuthority('awgment-account-admin')")
    @Operation(summary = "Cancel a scheduled erasure during the cooling-off period (the user stays disabled)")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Erasure cancelled"),
            @ApiResponse(responseCode = "404", description = "No erasure request for this user"),
            @ApiResponse(responseCode = "409", description = "Erasure already started")
    })
    public ResponseEntity<ErasureRequestResponse> cancel(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(erasureService.cancelErasure(id, callerPrincipalResolver.resolveCaller(jwt)));
    }

    @GetMapping
    @PreAuthorize("hasAuthority('awgment-account-admin')")
    @Operation(summary = "Status of the latest erasure request for the user")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Latest erasure request"),
            @ApiResponse(responseCode = "404", description = "No erasure request for this user")
    })
    public ResponseEntity<ErasureRequestResponse> status(@PathVariable Long id) {
        return ResponseEntity.ok(erasureService.getErasure(id));
    }
}
