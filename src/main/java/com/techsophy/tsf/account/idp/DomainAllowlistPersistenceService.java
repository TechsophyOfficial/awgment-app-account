package com.techsophy.tsf.account.idp;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.idp.dto.DomainAllowlistResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Single-transaction PostgreSQL persistence boundary for {@link DomainAllowlistEntity} mutations
 * and sanitized security audit logging (zero Keycloak network I/O inside {@code @Transactional}).
 */
@Service
public class DomainAllowlistPersistenceService {

    private final DomainAllowlistRepository domainAllowlistRepository;
    private final TrustedIdpRepository trustedIdpRepository;
    private final UserRepository userRepository;
    private final SecurityAuditService securityAuditService;
    private final IdGeneratorImpl idGenerator;

    public DomainAllowlistPersistenceService(
            DomainAllowlistRepository domainAllowlistRepository,
            TrustedIdpRepository trustedIdpRepository,
            UserRepository userRepository,
            SecurityAuditService securityAuditService,
            IdGeneratorImpl idGenerator) {
        this.domainAllowlistRepository = domainAllowlistRepository;
        this.trustedIdpRepository = trustedIdpRepository;
        this.userRepository = userRepository;
        this.securityAuditService = securityAuditService;
        this.idGenerator = idGenerator;
    }

    @Transactional
    public DomainAllowlistResponse createDomainAllowlistTx(
            String domainName,
            String idpAlias,
            boolean autoApprove,
            List<String> defaultRoles,
            CallerPrincipal caller) {
        TrustedIdpEntity trustedIdp = trustedIdpRepository.findByIdpAlias(idpAlias)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.VALIDATION_FAILED,
                        "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(idpAlias) + "' is not registered."
                ));
        if (!trustedIdp.isEnabled()) {
            throw new ApiException(
                    ApiErrorCode.IDP_TRUST_REVOKED,
                    "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(idpAlias) + "' is disabled."
            );
        }
        if (domainAllowlistRepository.existsByDomainNameAndIdpAlias(domainName, trustedIdp.getIdpAlias())) {
            throw new ApiException(
                    ApiErrorCode.DUPLICATE_RESOURCE,
                    "Domain allowlist entry already exists for this domain and IdP alias."
            );
        }

        DomainAllowlistEntity entity = new DomainAllowlistEntity();
        entity.setId(idGenerator.nextId().longValue());
        entity.setDomainName(domainName);
        entity.setIdpAlias(trustedIdp.getIdpAlias());
        entity.setAutoApprove(autoApprove);
        entity.setDefaultRoles(new ArrayList<>(defaultRoles));
        entity.setCreatedBy(caller.subject());
        entity.setUpdatedBy(caller.subject());

        DomainAllowlistEntity saved = domainAllowlistRepository.saveAndFlush(entity);

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("domainName", saved.getDomainName());
        auditMeta.put("idpAlias", saved.getIdpAlias());
        auditMeta.put("autoApprove", saved.isAutoApprove());
        auditMeta.put("defaultRolesCount", saved.getDefaultRoles().size());
        securityAuditService.record(
                "DOMAIN_ALLOWLIST_CREATED",
                "DOMAIN_ALLOWLIST",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                auditMeta
        );
        return DomainAllowlistResponse.from(saved);
    }

    @Transactional
    public DomainAllowlistResponse updateDomainAllowlistTx(
            Long id,
            boolean autoApprove,
            List<String> defaultRoles,
            Long expectedVersion,
            CallerPrincipal caller) {
        DomainAllowlistEntity existing = loadOrThrow(id);
        if (!Objects.equals(expectedVersion, existing.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }

        if (autoApprove) {
            TrustedIdpEntity trustedIdp = trustedIdpRepository.findByIdpAlias(existing.getIdpAlias())
                    .orElseThrow(() -> new ApiException(
                            ApiErrorCode.IDP_TRUST_REVOKED,
                            "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(existing.getIdpAlias())
                                    + "' is no longer configured."
                    ));
            if (!trustedIdp.isEnabled()) {
                throw new ApiException(
                        ApiErrorCode.IDP_TRUST_REVOKED,
                        "Trusted IdP '" + ProblemDetailFactory.sanitizeForLog(existing.getIdpAlias())
                                + "' is disabled."
                );
            }
        }

        existing.setAutoApprove(autoApprove);
        if (defaultRoles != null) {
            existing.setDefaultRoles(new ArrayList<>(defaultRoles));
        }
        existing.setUpdatedBy(caller.subject());

        DomainAllowlistEntity saved = domainAllowlistRepository.saveAndFlush(existing);

        Map<String, Object> auditMeta = new LinkedHashMap<>();
        auditMeta.put("domainName", saved.getDomainName());
        auditMeta.put("idpAlias", saved.getIdpAlias());
        auditMeta.put("autoApprove", saved.isAutoApprove());
        auditMeta.put("defaultRolesCount", saved.getDefaultRoles().size());
        securityAuditService.record(
                "DOMAIN_ALLOWLIST_UPDATED",
                "DOMAIN_ALLOWLIST",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                auditMeta
        );
        return DomainAllowlistResponse.from(saved);
    }

    @Transactional
    public void deleteDomainAllowlistTx(Long id, CallerPrincipal caller) {
        DomainAllowlistEntity existing = loadOrThrow(id);
        String domainName = existing.getDomainName();
        String idpAlias = existing.getIdpAlias();

        domainAllowlistRepository.delete(existing);
        domainAllowlistRepository.flush();

        securityAuditService.record(
                "DOMAIN_ALLOWLIST_DELETED",
                "DOMAIN_ALLOWLIST",
                String.valueOf(id),
                AuditOutcome.SUCCESS,
                caller.subject(),
                resolveActorUserId(caller.subject()),
                Map.of("domainName", domainName, "idpAlias", idpAlias)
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

    private DomainAllowlistEntity loadOrThrow(Long id) {
        return domainAllowlistRepository.findById(id)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Domain allowlist entry '" + id + "' was not found."
                ));
    }
}
