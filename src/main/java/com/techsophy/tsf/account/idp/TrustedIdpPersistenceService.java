package com.techsophy.tsf.account.idp;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.idp.dto.TrustedIdpResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Single-transaction PostgreSQL persistence boundary for {@link TrustedIdpEntity} mutations
 * and sanitized security audit logging (zero Keycloak network I/O inside {@code @Transactional}).
 */
@Service
public class TrustedIdpPersistenceService {

    private final TrustedIdpRepository trustedIdpRepository;
    private final DomainAllowlistRepository domainAllowlistRepository;
    private final UserRepository userRepository;
    private final SecurityAuditService securityAuditService;
    private final IdGeneratorImpl idGenerator;

    public TrustedIdpPersistenceService(
            TrustedIdpRepository trustedIdpRepository,
            DomainAllowlistRepository domainAllowlistRepository,
            UserRepository userRepository,
            SecurityAuditService securityAuditService,
            IdGeneratorImpl idGenerator) {
        this.trustedIdpRepository = trustedIdpRepository;
        this.domainAllowlistRepository = domainAllowlistRepository;
        this.userRepository = userRepository;
        this.securityAuditService = securityAuditService;
        this.idGenerator = idGenerator;
    }

    @Transactional
    public TrustedIdpResponse createTrustedIdpTx(
            String idpAlias,
            String externalTenantId,
            String tenantClaimName,
            boolean enabled,
            CallerPrincipal caller) {
        if (trustedIdpRepository.findByIdpAlias(idpAlias).isPresent()) {
            throw new ApiException(
                    ApiErrorCode.DUPLICATE_RESOURCE,
                    "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(idpAlias) + "' already exists."
            );
        }

        TrustedIdpEntity entity = new TrustedIdpEntity();
        entity.setId(idGenerator.nextId().longValue());
        entity.setIdpAlias(idpAlias);
        entity.setExternalTenantId(externalTenantId);
        entity.setTenantClaimName(tenantClaimName);
        entity.setEnabled(enabled);
        entity.setCreatedBy(caller.subject());
        entity.setUpdatedBy(caller.subject());

        TrustedIdpEntity saved = trustedIdpRepository.saveAndFlush(entity);

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("idpAlias", saved.getIdpAlias());
        auditMeta.put("tenantClaimName", saved.getTenantClaimName());
        auditMeta.put("enabled", saved.isEnabled());
        auditMeta.put("hasExternalTenantPin", saved.getExternalTenantId() != null);
        securityAuditService.record(
                "TRUSTED_IDP_CREATED",
                "TRUSTED_IDP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                auditMeta
        );
        return TrustedIdpResponse.from(saved);
    }

    @Transactional
    public TrustedIdpResponse updateTrustedIdpTx(
            Long id,
            boolean updateExternalTenantId,
            String externalTenantId,
            String tenantClaimName,
            boolean enabled,
            Long expectedVersion,
            CallerPrincipal caller) {
        TrustedIdpEntity existing = loadOrThrow(id);
        if (!Objects.equals(expectedVersion, existing.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }

        boolean wasEnabled = existing.isEnabled();
        if (updateExternalTenantId) {
            existing.setExternalTenantId(externalTenantId);
        }
        if (tenantClaimName != null) {
            existing.setTenantClaimName(tenantClaimName);
        }
        existing.setEnabled(enabled);
        existing.setUpdatedBy(caller.subject());

        TrustedIdpEntity saved = trustedIdpRepository.saveAndFlush(existing);
        String auditAction = (wasEnabled && !enabled) ? "TRUSTED_IDP_REVOKED" : "TRUSTED_IDP_UPDATED";

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("idpAlias", saved.getIdpAlias());
        auditMeta.put("tenantClaimName", saved.getTenantClaimName());
        auditMeta.put("enabled", saved.isEnabled());
        auditMeta.put("hasExternalTenantPin", saved.getExternalTenantId() != null);
        securityAuditService.record(
                auditAction,
                "TRUSTED_IDP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                auditMeta
        );
        return TrustedIdpResponse.from(saved);
    }

    @Transactional
    public void deleteTrustedIdpTx(Long id, CallerPrincipal caller) {
        TrustedIdpEntity existing = loadOrThrow(id);
        if (domainAllowlistRepository.existsByIdpAlias(existing.getIdpAlias())) {
            throw new ApiException(
                    ApiErrorCode.INVALID_STATE_TRANSITION,
                    "Cannot delete trusted IdP '" + ProblemDetailFactory.sanitizeForLog(existing.getIdpAlias())
                            + "' while domain allowlist policies reference it."
            );
        }

        String idpAlias = existing.getIdpAlias();
        trustedIdpRepository.delete(existing);
        trustedIdpRepository.flush();

        securityAuditService.record(
                "TRUSTED_IDP_DELETED",
                "TRUSTED_IDP",
                String.valueOf(id),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                Map.of("idpAlias", idpAlias)
        );
    }

    private Long resolveActorUserId(String subject) {
        if (subject == null || subject.isBlank()) {
            return null;
        }
        return userRepository.findByKeycloakSub(subject)
                .map(UserEntity::getId)
                .orElse(null);
    }

    private TrustedIdpEntity loadOrThrow(Long id) {
        return trustedIdpRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Trusted identity provider '" + id + "' was not found."
                ));
    }
}
