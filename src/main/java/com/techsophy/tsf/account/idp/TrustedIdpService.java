package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.idp.dto.CreateTrustedIdpRequest;
import com.techsophy.tsf.account.idp.dto.TrustedIdpResponse;
import com.techsophy.tsf.account.idp.dto.UpdateTrustedIdpRequest;
import com.techsophy.tsf.account.keycloak.KeycloakRealmClient;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.regex.Pattern;

/**
 * Orchestrates tenant trusted IdP management (UC-AUTH-07), verifying Keycloak realm IdP existence
 * strictly outside PostgreSQL transactions.
 */
@Service
public class TrustedIdpService {

    private static final String DEFAULT_TENANT_CLAIM_NAME = "idp_tenant_id";
    private static final int MAX_EXTERNAL_TENANT_ID_LENGTH = 128;
    private static final Pattern TENANT_CLAIM_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{1,64}$");

    private final TrustedIdpRepository trustedIdpRepository;
    private final TrustedIdpPersistenceService persistenceService;
    private final KeycloakRealmClient keycloakRealmClient;

    public TrustedIdpService(
            TrustedIdpRepository trustedIdpRepository,
            TrustedIdpPersistenceService persistenceService,
            KeycloakRealmClient keycloakRealmClient) {
        this.trustedIdpRepository = trustedIdpRepository;
        this.persistenceService = persistenceService;
        this.keycloakRealmClient = keycloakRealmClient;
    }

    @Transactional(readOnly = true)
    public PageResponse<TrustedIdpResponse> listTrustedIdps(int page, int size) {
        IdpCallerResolver.validatePagination(page, size);
        Pageable pageable = PageRequest.of(
                page,
                size,
                Sort.by(Sort.Order.asc("idpAlias"), Sort.Order.asc("id"))
        );
        Page<TrustedIdpEntity> resultPage = trustedIdpRepository.findAll(pageable);
        return PageResponse.from(resultPage.map(TrustedIdpResponse::from));
    }

    @Transactional(readOnly = true)
    public TrustedIdpResponse getTrustedIdp(Long id) {
        TrustedIdpEntity entity = trustedIdpRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Trusted identity provider '" + id + "' was not found."
                ));
        return TrustedIdpResponse.from(entity);
    }

    public TrustedIdpResponse createTrustedIdp(CreateTrustedIdpRequest request, CallerPrincipal caller) {
        String idpAlias = IdpCallerResolver.validateIdpAlias(request.idpAlias());
        String tenantClaimName = normalizeClaimForCreate(request.tenantClaimName());
        if (request.externalTenantId() == null) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "externalTenantId is required: pin the external directory (e.g. Entra 'tid', Google 'hd') "
                            + "so users from other tenants of the same IdP cannot be admitted."
            );
        }
        String externalTenantId = validateExternalTenantId(request.externalTenantId());
        boolean enabled = Boolean.TRUE.equals(request.enabled());

        // Perform Keycloak Admin REST check strictly outside any PostgreSQL transaction
        boolean existsInKeycloak = keycloakRealmClient.existsIdentityProvider(caller.tenantRealm(), idpAlias);
        if (!existsInKeycloak) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Identity provider '" + ProblemDetailFactory.sanitizeForLog(idpAlias)
                            + "' is not configured in the tenant Keycloak realm."
            );
        }

        return persistenceService.createTrustedIdpTx(
                idpAlias,
                externalTenantId,
                tenantClaimName,
                enabled,
                caller
        );
    }

    public TrustedIdpResponse updateTrustedIdp(Long id, UpdateTrustedIdpRequest request, CallerPrincipal caller) {
        String nextClaimName = validateClaimForUpdate(request.tenantClaimName());
        boolean updateExternalTenantId = request.externalTenantId() != null;
        String nextExternalTenantId = updateExternalTenantId
                ? validateExternalTenantId(request.externalTenantId())
                : null;
        boolean nextEnabled = Boolean.TRUE.equals(request.enabled());

        return persistenceService.updateTrustedIdpTx(
                id,
                updateExternalTenantId,
                nextExternalTenantId,
                nextClaimName,
                nextEnabled,
                request.version(),
                caller
        );
    }

    public void deleteTrustedIdp(Long id, CallerPrincipal caller) {
        persistenceService.deleteTrustedIdpTx(id, caller);
    }

    private static String normalizeClaimForCreate(String rawClaim) {
        if (rawClaim == null || rawClaim.isBlank()) {
            return DEFAULT_TENANT_CLAIM_NAME;
        }
        return validateClaimPattern(rawClaim);
    }

    private static String validateClaimForUpdate(String rawClaim) {
        if (rawClaim == null) {
            return null;
        }
        if (rawClaim.isBlank()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "tenantClaimName must not be blank."
            );
        }
        return validateClaimPattern(rawClaim);
    }

    private static String validateClaimPattern(String claim) {
        if (!TENANT_CLAIM_PATTERN.matcher(claim).matches()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "tenantClaimName must be 1 to 64 alphanumeric, dot, underscore, or hyphen characters."
            );
        }
        return claim;
    }

    private static String validateExternalTenantId(String rawExternalTenantId) {
        if (rawExternalTenantId == null) {
            return null;
        }
        if (rawExternalTenantId.isBlank()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "externalTenantId must not be blank when provided."
            );
        }
        if (IdpCallerResolver.containsWhitespaceOrControl(rawExternalTenantId)) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "externalTenantId must not contain whitespace or control characters."
            );
        }
        if (rawExternalTenantId.length() > MAX_EXTERNAL_TENANT_ID_LENGTH) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "externalTenantId must not exceed " + MAX_EXTERNAL_TENANT_ID_LENGTH + " characters."
            );
        }
        return rawExternalTenantId;
    }
}
