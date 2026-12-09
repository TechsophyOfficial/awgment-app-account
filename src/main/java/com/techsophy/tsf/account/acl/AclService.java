package com.techsophy.tsf.account.acl;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.acl.dto.AclEvaluationResponse;
import com.techsophy.tsf.account.acl.dto.AclResponse;
import com.techsophy.tsf.account.acl.dto.CreateAclRequest;
import com.techsophy.tsf.account.acl.dto.UpdateAclRequest;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * ACL administration ({@code UC-ACL-01..04}) and evaluation ({@code UC-ACL-05/06}). Evaluation is intentionally NOT
 * transactional: it only reads, and effective-role resolution may call Keycloak.
 */
@Service
public class AclService {

    static final String CONTEXT_AUTHORITY = "awgment-acl-evaluate-context";
    static final String DELEGATED_AUTHORITY = "awgment-acl-evaluate-delegated";
    private static final int MAX_PAGE_SIZE = 200;
    private static final Set<String> ALLOWED_SORT_PROPERTIES = Set.of("id", "name", "createdAt", "updatedAt");

    private final AclRepository aclRepository;
    private final AclDefinitionValidator definitionValidator;
    private final AclContextSchemaValidator contextValidator;
    private final AclPrincipalViewFactory viewFactory;
    private final AclEvaluator evaluator;
    private final SecurityAuditService securityAuditService;
    private final IdGeneratorImpl idGenerator;

    public AclService(
            AclRepository aclRepository,
            AclDefinitionValidator definitionValidator,
            AclContextSchemaValidator contextValidator,
            AclPrincipalViewFactory viewFactory,
            AclEvaluator evaluator,
            SecurityAuditService securityAuditService,
            IdGeneratorImpl idGenerator) {
        this.aclRepository = aclRepository;
        this.definitionValidator = definitionValidator;
        this.contextValidator = contextValidator;
        this.viewFactory = viewFactory;
        this.evaluator = evaluator;
        this.securityAuditService = securityAuditService;
        this.idGenerator = idGenerator;
    }

    // ------------------------------------------------------------------ UC-ACL-01

    @Transactional
    public AclResponse createAcl(CreateAclRequest request, CallerPrincipal caller) {
        String actor = requireSubject(caller);
        String name = request.name().trim();
        AclDefinitionValidator.Normalized def = definitionValidator.validate(
                request.allowedContextKeys(), request.read(), request.update(), request.delete());
        if (aclRepository.existsByNameIgnoreCase(name)) {
            throw duplicate(name);
        }
        AclEntity entity = new AclEntity();
        entity.setId(idGenerator.nextId().longValue());
        entity.setName(name);
        entity.setDescription(trimToNull(request.description()));
        apply(entity, def);
        entity.setCreatedBy(actor);
        entity.setUpdatedBy(actor);
        AclEntity saved;
        try {
            saved = aclRepository.saveAndFlush(entity);
        } catch (DataIntegrityViolationException ex) {
            throw duplicate(name);
        }
        audit("ACL_CREATED", saved, actor);
        return AclResponse.from(saved);
    }

    // ------------------------------------------------------------------ UC-ACL-02

    @Transactional
    public AclResponse updateAcl(Long id, UpdateAclRequest request, CallerPrincipal caller) {
        String actor = requireSubject(caller);
        AclEntity entity = load(id);
        if (!Objects.equals(request.version(), entity.getOptLockVersion())) {
            throw concurrent();
        }
        String name = request.name().trim();
        AclDefinitionValidator.Normalized def = definitionValidator.validate(
                request.allowedContextKeys(), request.read(), request.update(), request.delete());
        if (aclRepository.existsByNameIgnoreCaseAndIdNot(name, id)) {
            throw duplicate(name);
        }
        entity.setName(name);
        entity.setDescription(trimToNull(request.description()));
        apply(entity, def);
        entity.setUpdatedBy(actor);
        AclEntity saved;
        try {
            saved = aclRepository.saveAndFlush(entity);
        } catch (ObjectOptimisticLockingFailureException ex) {
            throw concurrent();
        } catch (DataIntegrityViolationException ex) {
            throw duplicate(name);
        }
        audit("ACL_UPDATED", saved, actor);
        return AclResponse.from(saved);
    }

    // ------------------------------------------------------------------ UC-ACL-03

    @Transactional(readOnly = true)
    public PageResponse<AclResponse> listAcls(String q, int page, int size, String sort) {
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + ".");
        }
        Pageable pageable = PageRequest.of(page, size, parseSort(sort));
        Page<AclEntity> result = aclRepository.findAll(AclSpecifications.namePrefix(q), pageable);
        return PageResponse.from(result.map(AclResponse::from));
    }

    @Transactional(readOnly = true)
    public AclResponse getAcl(Long id) {
        return AclResponse.from(load(id));
    }

    // ------------------------------------------------------------------ UC-ACL-04

    @Transactional
    public void deleteAcl(Long id, CallerPrincipal caller) {
        String actor = requireSubject(caller);
        AclEntity entity = load(id);
        // Delete by id: when two requests race, the loser removes nothing and is told "not found" (not "conflict").
        if (aclRepository.deleteByIdReturningCount(id) == 0) {
            throw new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "ACL '" + id + "' was not found.");
        }
        audit("ACL_DELETED", entity, actor);
    }

    // ------------------------------------------------------------------ UC-ACL-05

    /** Evaluates the authenticated caller's OWN principal; {@code context} needs a trusted service account. */
    public AclEvaluationResponse evaluate(Long id, Map<String, Object> context, CallerPrincipal caller) {
        requireSubject(caller);
        AclEntity acl = load(id);
        boolean mayCarryContext = caller.verifiedServiceAccount() && caller.directRoles().contains(CONTEXT_AUTHORITY);
        Map<String, Object> validated = contextValidator.validate(context, acl.getAllowedContextKeys(), mayCarryContext);
        AclEvaluationView view = viewFactory.forCaller(caller, validated);
        return decide(acl, view);
    }

    // ------------------------------------------------------------------ UC-ACL-06

    /**
     * Evaluates an ACL for a user with the trusted service's authoritative {@code context}. Two callers may do this:
     * a verified service account holding {@code awgment-acl-evaluate-delegated} (names the user in
     * {@code subjectUserId}), or an allowlisted service client presenting an RFC 8693 {@code act} token for the user
     * (the token's own subject is the user).
     */
    public AclEvaluationResponse evaluateForSubject(
            Long id, Long subjectUserId, Map<String, Object> context, CallerPrincipal caller) {
        requireSubject(caller);
        boolean serviceRoute = caller.verifiedServiceAccount() && caller.directRoles().contains(DELEGATED_AUTHORITY);
        boolean actRoute = !caller.verifiedServiceAccount() && caller.delegatedActorClientId() != null;
        if (!serviceRoute && !actRoute) {
            throw new ApiException(ApiErrorCode.ACCESS_DENIED,
                    "Delegated ACL evaluation requires a verified service account with '" + DELEGATED_AUTHORITY
                            + "' or an act token from an allowed service client.");
        }
        if (serviceRoute && subjectUserId == null) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "subjectUserId is required");
        }
        AclEntity acl = load(id);
        Map<String, Object> validated = contextValidator.validate(context, acl.getAllowedContextKeys(), true);
        AclEvaluationView view = serviceRoute
                ? viewFactory.forSubject(caller.tenantRealm(), subjectUserId, validated)
                : viewFactory.forCaller(caller, validated);
        if (actRoute && subjectUserId != null && !String.valueOf(subjectUserId).equals(view.userId())) {
            throw new ApiException(ApiErrorCode.ACCESS_DENIED,
                    "The act token is for a different user than subjectUserId.");
        }
        return decide(acl, view);
    }

    // ------------------------------------------------------------------ helpers

    private AclEvaluationResponse decide(AclEntity acl, AclEvaluationView view) {
        return new AclEvaluationResponse(
                acl.getId(),
                acl.getName(),
                evaluator.evaluate(acl.getReadPermissions(), view),
                evaluator.evaluate(acl.getUpdatePermissions(), view),
                evaluator.evaluate(acl.getDeletePermissions(), view));
    }

    private AclEntity load(Long id) {
        return aclRepository.findById(id).orElseThrow(() -> new ApiException(
                ApiErrorCode.RESOURCE_NOT_FOUND, "ACL '" + id + "' was not found."));
    }

    private static void apply(AclEntity entity, AclDefinitionValidator.Normalized def) {
        entity.setAllowedContextKeys(def.allowedContextKeys());
        entity.setReadPermissions(def.read());
        entity.setUpdatePermissions(def.update());
        entity.setDeletePermissions(def.delete());
    }

    private void audit(String action, AclEntity acl, String actor) {
        securityAuditService.record(action, "ACL", String.valueOf(acl.getId()), AuditOutcome.SUCCESS, actor, null,
                Map.of("name", acl.getName()));
    }

    private static String requireSubject(CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        return caller.subject().trim();
    }

    private static ApiException duplicate(String name) {
        return new ApiException(ApiErrorCode.DUPLICATE_RESOURCE,
                "An ACL named '" + ProblemDetailFactory.sanitizeForLog(name) + "' already exists.");
    }

    private static ApiException concurrent() {
        return new ApiException(ApiErrorCode.CONCURRENT_MODIFICATION,
                "Resource was modified concurrently. Please reload and retry.");
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static Sort parseSort(String sortParam) {
        if (sortParam == null || sortParam.isBlank()) {
            return Sort.by(Sort.Direction.DESC, "createdAt");
        }
        String[] parts = sortParam.split(",", -1);
        if (parts.length > 2) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Invalid sort parameter format.");
        }
        String property = parts[0].trim();
        if (!ALLOWED_SORT_PROPERTIES.contains(property)) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED,
                    "Sort property '" + ProblemDetailFactory.sanitizeForLog(property) + "' is not allowed.");
        }
        Sort.Direction direction = Sort.Direction.DESC;
        if (parts.length == 2 && !parts[1].isBlank()) {
            try {
                direction = Sort.Direction.fromString(parts[1].trim());
            } catch (IllegalArgumentException ex) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Sort direction must be 'asc' or 'desc'.");
            }
        }
        return Sort.by(direction, property);
    }
}
