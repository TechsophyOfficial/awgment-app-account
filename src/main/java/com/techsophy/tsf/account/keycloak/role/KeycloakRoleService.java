package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.governance.RoleTier;
import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;
import com.techsophy.tsf.account.keycloak.KeycloakRoleSummary;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.role.dto.CreateClientRoleRequest;
import com.techsophy.tsf.account.keycloak.role.dto.KeycloakRoleResponse;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Orchestrates governed Keycloak role discovery ({@code UC-KC-01}) and non-composite
 * application client role creation ({@code UC-KC-02}) strictly outside DB transactions.
 */
@Service
public class KeycloakRoleService {

    private static final int MAX_PAGE_SIZE = 200;
    private static final Set<String> RESERVED_EXACT_NAMES = Set.of("offline_access", "uma_authorization");
    private static final String RESERVED_AWGMENT_PREFIX = "awgment-";
    private static final String RESERVED_DEFAULT_ROLES_PREFIX = "default-roles-";

    private final KeycloakUserSyncClient keycloakUserSyncClient;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final AwgmentSecurityProperties securityProperties;
    private final SecurityAuditService securityAuditService;

    public KeycloakRoleService(
            KeycloakUserSyncClient keycloakUserSyncClient,
            RoleGovernancePolicy roleGovernancePolicy,
            AwgmentSecurityProperties securityProperties,
            SecurityAuditService securityAuditService) {
        this.keycloakUserSyncClient = keycloakUserSyncClient;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.securityProperties = securityProperties;
        this.securityAuditService = securityAuditService;
    }

    public PageResponse<KeycloakRoleResponse> listRoles(
            KeycloakRoleScope scope,
            String clientName,
            String query,
            int page,
            int size,
            CallerPrincipal caller) {
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }

        String normalizedClient = (clientName == null || clientName.isBlank()) ? null : clientName.trim();
        String normalizedQuery = (query == null || query.isBlank()) ? null : query.trim().toLowerCase(Locale.ROOT);

        List<KeycloakRoleSummary> allRoles = keycloakUserSyncClient.listManageableRoles(caller.tenantRealm());
        List<KeycloakRoleSummary> filtered = new ArrayList<>(allRoles.size());
        for (KeycloakRoleSummary role : allRoles) {
            if (matchesFilter(role, scope, normalizedClient, normalizedQuery)) {
                filtered.add(role);
            }
        }

        int totalElements = filtered.size();
        int totalPages = totalElements == 0 ? 0 : (int) Math.ceil((double) totalElements / size);
        int fromIndex = Math.min(page * size, totalElements);
        int toIndex = Math.min(fromIndex + size, totalElements);

        List<KeycloakRoleSummary> slice = filtered.subList(fromIndex, toIndex);
        if (slice.isEmpty()) {
            return new PageResponse<>(List.of(), page, size, totalElements, totalPages);
        }

        Set<String> rolesToExpand = new LinkedHashSet<>();
        if (caller.directRoles() != null) {
            for (String callerRole : caller.directRoles()) {
                if (callerRole != null && !callerRole.isBlank()) {
                    rolesToExpand.add(callerRole.trim());
                }
            }
        }
        for (KeycloakRoleSummary summary : slice) {
            if (summary.composite()) {
                rolesToExpand.add(summary.name().trim());
            }
        }
        Map<String, Set<String>> precomputedClosures = roleGovernancePolicy.expandEffectiveRolesBatch(
                caller.tenantRealm(), rolesToExpand);
        Set<String> callerEffectiveRoles = new LinkedHashSet<>();
        if (caller.directRoles() != null) {
            for (String callerRole : caller.directRoles()) {
                if (callerRole != null && !callerRole.isBlank()) {
                    String trimmed = callerRole.trim();
                    callerEffectiveRoles.addAll(
                            precomputedClosures.getOrDefault(trimmed, Set.of(trimmed)));
                }
            }
        }

        List<KeycloakRoleResponse> content = new ArrayList<>(slice.size());
        for (KeycloakRoleSummary summary : slice) {
            String trimmedName = summary.name().trim();
            Set<String> roleClosure = summary.composite()
                    ? precomputedClosures.getOrDefault(trimmedName, Set.of(trimmedName))
                    : Set.of(trimmedName);
            RoleTier tier = roleGovernancePolicy.highestTier(roleClosure);
            boolean assignable = roleGovernancePolicy.canCallerAssignRole(callerEffectiveRoles, roleClosure);
            content.add(new KeycloakRoleResponse(
                    summary.id(),
                    summary.name(),
                    summary.description(),
                    summary.scope(),
                    summary.clientName(),
                    summary.composite(),
                    tier.level(),
                    assignable
            ));
        }

        return new PageResponse<>(content, page, size, totalElements, totalPages);
    }

    public KeycloakRoleResponse createClientRole(
            String clientName,
            CreateClientRoleRequest request,
            CallerPrincipal caller) {
        String trimmedClient = clientName != null ? clientName.trim() : "";
        if (!securityProperties.isClientManageable(trimmedClient)) {
            throw new ApiException(
                    ApiErrorCode.FORBIDDEN_CLIENT,
                    "Client '" + ProblemDetailFactory.sanitizeForLog(trimmedClient) + "' is not manageable."
            );
        }

        String trimmedRole = request.name().trim();
        assertNotReservedRoleName(trimmedRole);
        String trimmedDescription = (request.description() == null || request.description().isBlank())
                ? null
                : request.description().trim();

        KeycloakRoleSummary created = keycloakUserSyncClient.createClientRole(
                caller.tenantRealm(),
                trimmedClient,
                trimmedRole,
                trimmedDescription
        );

        securityAuditService.recordIsolated(
                "KEYCLOAK_CLIENT_ROLE_CREATED",
                "KEYCLOAK_ROLE",
                created.name(),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("clientName", trimmedClient, "scope", KeycloakRoleScope.CLIENT.name())
        );

        return new KeycloakRoleResponse(
                created.id(),
                created.name(),
                created.description(),
                created.scope(),
                created.clientName(),
                created.composite(),
                RoleTier.TIER_3_APP_USER.level(),
                true
        );
    }

    private static boolean matchesFilter(
            KeycloakRoleSummary role,
            KeycloakRoleScope scope,
            String clientName,
            String queryLower) {
        if (role == null || role.name() == null || role.name().isBlank()) {
            return false;
        }
        if (scope != null && role.scope() != scope) {
            return false;
        }
        if (clientName != null) {
            if (role.clientName() == null || !role.clientName().equalsIgnoreCase(clientName)) {
                return false;
            }
        }
        if (queryLower != null) {
            boolean nameMatches = role.name() != null
                    && role.name().toLowerCase(Locale.ROOT).contains(queryLower);
            boolean descMatches = role.description() != null
                    && role.description().toLowerCase(Locale.ROOT).contains(queryLower);
            return nameMatches || descMatches;
        }
        return true;
    }

    private static void assertNotReservedRoleName(String roleName) {
        String lower = roleName.toLowerCase(Locale.ROOT);
        if (lower.startsWith(RESERVED_AWGMENT_PREFIX)
                || lower.startsWith(RESERVED_DEFAULT_ROLES_PREFIX)
                || RESERVED_EXACT_NAMES.contains(lower)) {
            throw new ApiException(
                    ApiErrorCode.RESERVED_ROLE_NAME,
                    "Role name '" + ProblemDetailFactory.sanitizeForLog(roleName)
                            + "' uses a reserved prefix or built-in name."
            );
        }
    }
}
