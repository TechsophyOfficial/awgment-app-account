package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.idp.dto.CreateDomainAllowlistRequest;
import com.techsophy.tsf.account.idp.dto.DomainAllowlistResponse;
import com.techsophy.tsf.account.idp.dto.UpdateDomainAllowlistRequest;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Orchestrates trusted-IdP domain allowlist management (UC-AUTH-08), verifying RFC hostname syntax
 * and enforcing strictly Tier 3 {@code defaultRoles} via {@link RoleGovernancePolicy} outside DB transactions.
 */
@Service
public class DomainAllowlistService {

    private static final int MAX_DEFAULT_ROLES_SIZE = 100;
    private static final int MAX_ROLE_NAME_LENGTH = 255;
    private static final Pattern RFC_DNS_DOMAIN_PATTERN = Pattern.compile(
            "^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?!\\d+$)[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
    );

    private final DomainAllowlistRepository domainAllowlistRepository;
    private final DomainAllowlistPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;

    public DomainAllowlistService(
            DomainAllowlistRepository domainAllowlistRepository,
            DomainAllowlistPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy) {
        this.domainAllowlistRepository = domainAllowlistRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
    }

    @Transactional(readOnly = true)
    public PageResponse<DomainAllowlistResponse> listDomainAllowlist(String idpAlias, int page, int size) {
        IdpCallerResolver.validatePagination(page, size);
        Pageable pageable = PageRequest.of(
                page,
                size,
                Sort.by(Sort.Order.asc("domainName"), Sort.Order.asc("id"))
        );
        Page<DomainAllowlistEntity> resultPage;
        if (idpAlias != null && !idpAlias.isBlank()) {
            resultPage = domainAllowlistRepository.findByIdpAlias(idpAlias.trim(), pageable);
        } else {
            resultPage = domainAllowlistRepository.findAll(pageable);
        }
        return PageResponse.from(resultPage.map(DomainAllowlistResponse::from));
    }

    @Transactional(readOnly = true)
    public DomainAllowlistResponse getDomainAllowlist(Long id) {
        DomainAllowlistEntity entity = domainAllowlistRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Domain allowlist entry '" + id + "' was not found."
                ));
        return DomainAllowlistResponse.from(entity);
    }

    public DomainAllowlistResponse createDomainAllowlist(
            CreateDomainAllowlistRequest request, CallerPrincipal caller) {
        String domainName = normalizeAndValidateDnsDomain(request.domainName());
        String idpAlias = IdpCallerResolver.validateIdpAlias(request.idpAlias());
        List<String> normalizedRoles = normalizeAndValidateDefaultRoles(request.defaultRoles());

        // Enforce strictly Tier 3 composite-role governance OUTSIDE any PostgreSQL transaction
        roleGovernancePolicy.assertStrictlyTier3Roles(caller.tenantRealm(), normalizedRoles);

        return persistenceService.createDomainAllowlistTx(
                domainName,
                idpAlias,
                Boolean.TRUE.equals(request.autoApprove()),
                normalizedRoles,
                caller
        );
    }

    public DomainAllowlistResponse updateDomainAllowlist(
            Long id, UpdateDomainAllowlistRequest request, CallerPrincipal caller) {
        List<String> normalizedRoles = request.defaultRoles() != null
                ? normalizeAndValidateDefaultRoles(request.defaultRoles())
                : null;
        boolean nextAutoApprove = Boolean.TRUE.equals(request.autoApprove());

        DomainAllowlistEntity snapshot = domainAllowlistRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Domain allowlist entry '" + id + "' was not found."
                ));

        List<String> rolesToValidate = normalizedRoles != null
                ? normalizedRoles
                : (nextAutoApprove ? snapshot.getDefaultRoles() : List.of());

        // Enforce strictly Tier 3 composite-role governance OUTSIDE any PostgreSQL transaction
        roleGovernancePolicy.assertStrictlyTier3Roles(caller.tenantRealm(), rolesToValidate);

        return persistenceService.updateDomainAllowlistTx(
                id,
                nextAutoApprove,
                normalizedRoles,
                request.version(),
                caller
        );
    }

    public void deleteDomainAllowlist(Long id, CallerPrincipal caller) {
        persistenceService.deleteDomainAllowlistTx(id, caller);
    }

    private static String normalizeAndValidateDnsDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "domainName must not be blank.");
        }
        if (IdpCallerResolver.containsWhitespaceOrControl(rawDomain)) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "domainName must not contain whitespace or control characters."
            );
        }
        String normalized = rawDomain.toLowerCase(Locale.ROOT);
        if (!RFC_DNS_DOMAIN_PATTERN.matcher(normalized).matches()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "domainName must be a valid RFC DNS hostname with at least two labels (max 253 chars)."
            );
        }
        return normalized;
    }

    private static List<String> normalizeAndValidateDefaultRoles(List<String> rawRoles) {
        if (rawRoles == null || rawRoles.isEmpty()) {
            return List.of();
        }
        if (rawRoles.size() > MAX_DEFAULT_ROLES_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "defaultRoles must not exceed " + MAX_DEFAULT_ROLES_SIZE + " items."
            );
        }
        LinkedHashSet<String> deduplicated = new LinkedHashSet<>();
        for (String role : rawRoles) {
            if (role == null || role.isBlank()) {
                throw new ApiException(
                        ApiErrorCode.VALIDATION_FAILED,
                        "defaultRoles must not contain null or blank entries."
                );
            }
            String trimmed = role.trim();
            if (trimmed.length() > MAX_ROLE_NAME_LENGTH) {
                throw new ApiException(
                        ApiErrorCode.VALIDATION_FAILED,
                        "defaultRoles entries must not exceed " + MAX_ROLE_NAME_LENGTH + " characters."
                );
            }
            deduplicated.add(trimmed);
        }
        return new ArrayList<>(deduplicated);
    }
}
