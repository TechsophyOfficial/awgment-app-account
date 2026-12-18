package com.techsophy.tsf.account.keycloak;

import org.keycloak.representations.idm.PartialImportRepresentation;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserStatus;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.ClientBuilder;
import jakarta.ws.rs.core.Response;
import lombok.extern.slf4j.Slf4j;
import org.jboss.resteasy.client.jaxrs.ResteasyClientBuilder;
import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.JacksonProvider;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.GroupResource;
import org.keycloak.admin.client.resource.GroupsResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.admin.client.resource.UsersResource;
import org.keycloak.representations.idm.ClientMappingsRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.MappingsRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Keycloak 26 Admin Client implementation for coalesced user reconciliation (with
 * {@code awgment_sync_version} pre-write fencing and zero password handling), bounded
 * synchronous revocation on an isolated thread/client pool with Micrometer SLA counter,
 * and cycle-safe multi-client/group-effective composite role expansion.
 */
@Slf4j
@Component
public class KeycloakAdminUserSyncClient implements KeycloakUserSyncClient, RoleCompositeExpander, AutoCloseable {

    private static final int ADMIN_POOL_SIZE = 20;
    private static final int REVOKE_CORE_THREADS = 4;
    private static final int REVOKE_MAX_THREADS = 16;
    private static final int REVOKE_QUEUE_CAPACITY = 32;
    private static final int MIN_HTTP_TIMEOUT_MS = 100;
    private static final int MAX_HTTP_TIMEOUT_MS = 9500;
    private static final String ATTR_AWGMENT_STATUS = "awgment_status";
    private static final String ATTR_USER_ID = "userId";
    private static final String ATTR_AWGMENT_SYNC_VERSION = "awgment_sync_version";
    private static final String ATTR_LOCALE = "locale";
    private static final String REVOCATION_FAILED_METRIC = "awgment_revocation_sync_failed_total";
    private static final Set<String> PROTECTED_DEFAULT_ROLES = Set.of("offline_access", "uma_authorization");
    private static final Set<String> BUILTIN_KEYCLOAK_CLIENTS = Set.of(
            "account",
            "account-console",
            "admin-cli",
            "broker",
            "realm-management",
            "security-admin-console"
    );

    private final KeycloakAdminProperties properties;
    private final AwgmentSecurityProperties securityProperties;
    private final OutboxProperties outboxProperties;
    private final MeterRegistry meterRegistry;
    private final String trustedClientId;
    private final Function<KeycloakAdminProperties, Keycloak> clientFactory;
    private final boolean reuseSharedClient;
    private final Object clientLock = new Object();
    private final ExecutorService revocationExecutor;
    private volatile Keycloak sharedClient;
    private volatile Keycloak revocationClient;
    private volatile long revocationClientTimeoutMs = -1L;

    @Autowired
    public KeycloakAdminUserSyncClient(
            KeycloakAdminProperties properties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            MeterRegistry meterRegistry) {
        this(properties, securityProperties, outboxProperties, meterRegistry,
                KeycloakAdminUserSyncClient::buildBoundedClient, true);
    }

    KeycloakAdminUserSyncClient(
            KeycloakAdminProperties properties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            MeterRegistry meterRegistry,
            Function<KeycloakAdminProperties, Keycloak> clientFactory,
            boolean reuseSharedClient) {
        this(properties, securityProperties, outboxProperties, meterRegistry,
                clientFactory, reuseSharedClient, createDefaultRevocationExecutor());
    }

    KeycloakAdminUserSyncClient(
            KeycloakAdminProperties properties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            MeterRegistry meterRegistry,
            Function<KeycloakAdminProperties, Keycloak> clientFactory,
            boolean reuseSharedClient,
            ExecutorService revocationExecutor) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.securityProperties = securityProperties;
        this.outboxProperties = Objects.requireNonNull(outboxProperties, "outboxProperties must not be null");
        this.meterRegistry = meterRegistry;
        this.trustedClientId = securityProperties != null && securityProperties.getTrustedClientId() != null
                && !securityProperties.getTrustedClientId().isBlank()
                ? securityProperties.getTrustedClientId().trim()
                : "awgment-account";
        this.clientFactory = Objects.requireNonNull(clientFactory, "clientFactory must not be null");
        this.reuseSharedClient = reuseSharedClient;
        this.revocationExecutor = Objects.requireNonNull(revocationExecutor, "revocationExecutor must not be null");
    }

    private static ExecutorService createDefaultRevocationExecutor() {
        AtomicInteger counter = new AtomicInteger(1);
        return new ThreadPoolExecutor(
                REVOKE_CORE_THREADS,
                REVOKE_MAX_THREADS,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(REVOKE_QUEUE_CAPACITY),
                runnable -> {
                    Thread thread = new Thread(runnable, "awgment-kc-revoke-" + counter.getAndIncrement());
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy()
        );
    }

    ExecutorService revocationExecutor() {
        return revocationExecutor;
    }

    @Override
    public ReconcileResult reconcileUser(String realm, UserReconcilePayload payload) {
        requireRealmName(realm);
        Objects.requireNonNull(payload, "payload must not be null");
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                UsersResource usersResource = realmResource.users();

                UserRepresentation existing = findExistingUser(usersResource, payload);
                if (existing != null) {
                    return updateExistingUser(realm, realmResource, usersResource, existing, payload, safeRealm);
                }

                UserRepresentation newUser = buildNewUserRepresentation(payload);
                String createdSub = createUserInKeycloak(usersResource, newUser, payload);
                if (createdSub == null) {
                    // 409 race fallback: user was created concurrently (strictly unbound KEYCLOAK_LOCAL only)
                    UserRepresentation concurrent = isUnboundLocalUser(payload)
                            ? findAdoptableByUsername(usersResource, payload)
                            : null;
                    if (concurrent == null) {
                        throw new ApiException(
                                ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                "Keycloak reported conflict creating user in realm '" + safeRealm
                                        + "' but lookup returned empty."
                        );
                    }
                    return updateExistingUser(realm, realmResource, usersResource, concurrent, payload, safeRealm);
                }

                UserResource createdUserRes = usersResource.get(createdSub);
                if (payload.desiredRoles() != null) {
                    convergeRoles(realm, realmResource, createdUserRes, payload.desiredRoles());
                }
                if (payload.desiredGroups() != null) {
                    convergeGroups(realmResource, createdUserRes, payload.desiredGroups(), safeRealm);
                }
                if (requiresSessionLogout(payload.status())) {
                    createdUserRes.logout();
                }
                return new ReconcileResult(createdSub, false);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to reconcile userId={} in Keycloak realm '{}': {}",
                    payload.userId(), safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to reconcile user in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public boolean accountExists(String realm, String userName, String emailId) {
        requireRealmName(realm);
        return upstream(realm, "look up an account", keycloak -> {
            UsersResource users = keycloak.realm(realm).users();
            return !safeList(users.searchByUsername(userName, true)).isEmpty()
                    || !safeList(users.searchByEmail(emailId, true)).isEmpty();
        });
    }

    @Override
    public Set<String> fetchEnabledUserClientRoles(String tenantRealm, String keycloakSub) {
        requireRealmName(tenantRealm);
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return Set.of();
        }
        return upstream(tenantRealm, "read the operator's roles", keycloak -> {
            RealmResource realmResource = keycloak.realm(tenantRealm);
            ClientRepresentation trusted = resolveManageableClients(realmResource).stream()
                    .filter(c -> trustedClientId.equalsIgnoreCase(c.getClientId()))
                    .findFirst()
                    .orElseThrow(() -> new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "The trusted client was not found in Keycloak."));
            try {
                UserResource user = realmResource.users().get(keycloakSub.trim());
                if (!Boolean.TRUE.equals(user.toRepresentation().isEnabled())) {
                    return Set.<String>of();
                }
                return safeList(user.roles().clientLevel(trusted.getId()).listEffective()).stream()
                        .map(RoleRepresentation::getName)
                        .collect(java.util.stream.Collectors.toUnmodifiableSet());
            } catch (NotFoundException gone) {
                verifyRealmExists(realmResource, ProblemDetailFactory.sanitizeForLog(tenantRealm));
                return Set.<String>of();
            }
        });
    }

    private <T> T upstream(String realm, String action, java.util.function.Function<Keycloak, T> operation) {
        try {
            return executeWithClient(operation);
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.warn("Failed to {} in realm '{}': {}", action, ProblemDetailFactory.sanitizeForLog(realm),
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            throw new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "Keycloak request failed.");
        }
    }

    @Override
    public Map<Long, String> importUsers(String realm, List<UserReconcilePayload> payloads) {
        requireRealmName(realm);
        if (payloads.isEmpty()) {
            return Map.of();
        }
        return upstream(realm, "import users", keycloak -> {
            RealmResource realmResource = keycloak.realm(realm);
            // Only roles that already exist are sent: partial import silently creates unknown ones
            Map<String, String> clientRoleOwner = new LinkedHashMap<>();
            for (ClientRepresentation client : resolveManageableClients(realmResource)) {
                indexClientRoles(realmResource, client.getId()).keySet()
                        .forEach(role -> clientRoleOwner.putIfAbsent(role, client.getClientId()));
            }
            Set<String> realmRoles = indexRealmRoles(realmResource).keySet();
            Map<String, String> groupPaths = new LinkedHashMap<>();
            Map<String, Long> userIdByName = new LinkedHashMap<>();
            List<UserRepresentation> users = new ArrayList<>(payloads.size());
            for (UserReconcilePayload payload : payloads) {
                UserRepresentation user = buildNewUserRepresentation(payload);
                List<String> realmLevel = new ArrayList<>();
                String defaultRole = "default-roles-" + realm.toLowerCase(Locale.ROOT);
                if (realmRoles.contains(defaultRole)) {
                    realmLevel.add(defaultRole);
                }
                Map<String, List<String>> clientLevel = new LinkedHashMap<>();
                for (String role : normalizeRoles(payload.desiredRoles())) {
                    if (clientRoleOwner.containsKey(role)) {
                        clientLevel.computeIfAbsent(clientRoleOwner.get(role), k -> new ArrayList<>()).add(role);
                    } else if (realmRoles.contains(role)) {
                        realmLevel.add(role);
                    } else {
                        throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Unknown role in import.");
                    }
                }
                user.setRealmRoles(realmLevel);
                user.setClientRoles(clientLevel);
                user.setGroups(normalizeRoles(payload.desiredGroups()).stream()
                        .map(id -> groupPaths.computeIfAbsent(
                                id, g -> groupPath(realmResource, g)))
                        .toList());
                users.add(user);
                userIdByName.put(payload.userName().toLowerCase(Locale.ROOT), payload.userId());
            }
            PartialImportRepresentation request = new PartialImportRepresentation();
            request.setIfResourceExists(PartialImportRepresentation.Policy.FAIL.name());
            request.setUsers(users);
            try (Response response = realmResource.partialImport(request)) {
                if (response.getStatus() != Response.Status.OK.getStatusCode()) {
                    throw new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak partial import failed with HTTP " + response.getStatus());
                }
                Map<Long, String> imported = new LinkedHashMap<>();
                Map<?, ?> body = response.readEntity(Map.class);
                if (body == null || !(body.get("results") instanceof List<?> results)) {
                    throw new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak partial import returned no results.");
                }
                for (Object entry : results) {
                    Map<?, ?> result = (Map<?, ?>) entry;
                    Long userId = userIdByName.get(
                            String.valueOf(result.get("resourceName")).toLowerCase(Locale.ROOT));
                    if (userId != null && result.get("id") != null) {
                        imported.put(userId, String.valueOf(result.get("id")));
                    }
                }
                return imported;
            }
        });
    }

    private static String groupPath(RealmResource realmResource, String groupId) {
        var group = realmResource.groups().group(groupId).toRepresentation();
        if (group == null || group.getPath() == null) {
            throw new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "A group is missing in Keycloak.");
        }
        return group.getPath();
    }

    @Override
    public void deleteUser(String realm, String keycloakSub) {
        requireRealmName(realm);
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return;
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            executeWithClient(keycloak -> {
                try (Response response = keycloak.realm(realm).users().delete(keycloakSub.trim())) {
                    int status = response.getStatus();
                    if (status != Response.Status.NO_CONTENT.getStatusCode()
                            && status != Response.Status.NOT_FOUND.getStatusCode()) {
                        throw new IllegalStateException("Keycloak user delete failed with HTTP " + status);
                    }
                }
                return null;
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to delete Keycloak user in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to delete Keycloak user in realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public boolean revokeUserSynchronously(String realm, String keycloakSub, long syncVersion, String statusName) {
        return revokeUserSynchronouslyWithOutcome(realm, keycloakSub, syncVersion, statusName)
                == RevocationAttemptOutcome.REVOKED;
    }

    @Override
    public RevocationAttemptOutcome revokeUserSynchronouslyWithOutcome(
            String realm, String keycloakSub, long syncVersion, String statusName) {
        requireRealmName(realm);
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE;
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        String targetSub = keycloakSub.trim();
        long timeoutMs = Math.max(500L, Math.min(outboxProperties.getSyncRevokeTimeoutMs(), 10 * 1000L));
        AtomicBoolean writeAttempted = new AtomicBoolean(false);
        Future<RevocationAttemptOutcome> future = null;

        try {
            future = revocationExecutor.submit(() -> executeWithRevocationClient(timeoutMs, keycloak -> {
                UserResource userRes = keycloak.realm(realm).users().get(targetSub);
                UserRepresentation rep = userRes.toRepresentation();
                if (rep == null) {
                    return RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE;
                }
                if (parseSyncVersion(rep.getAttributes()) > syncVersion) {
                    return RevocationAttemptOutcome.FENCED;
                }
                rep.setEnabled(false);
                Map<String, List<String>> attrs = rep.getAttributes() != null
                        ? new LinkedHashMap<>(rep.getAttributes())
                        : new LinkedHashMap<>();
                setOrRemoveManagedAttribute(attrs, ATTR_AWGMENT_STATUS, statusName);
                setOrRemoveManagedAttribute(attrs, ATTR_AWGMENT_SYNC_VERSION, String.valueOf(syncVersion));
                rep.setAttributes(attrs);
                writeAttempted.set(true);
                userRes.update(rep);
                userRes.logout();
                return RevocationAttemptOutcome.REVOKED;
            }));
            return future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ex) {
            recordRevocationFailureMetric(realm, safeRealm, ex);
            return RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE;
        } catch (TimeoutException ex) {
            future.cancel(true);
            recordRevocationFailureMetric(realm, safeRealm, ex);
            return RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
        } catch (InterruptedException ex) {
            if (future != null) {
                future.cancel(true);
            }
            Thread.currentThread().interrupt();
            recordRevocationFailureMetric(realm, safeRealm, ex);
            return RevocationAttemptOutcome.DEFERRED_UNCERTAIN;
        } catch (Exception ex) {
            recordRevocationFailureMetric(realm, safeRealm, ex);
            return writeAttempted.get()
                    ? RevocationAttemptOutcome.DEFERRED_UNCERTAIN
                    : RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE;
        }
    }

    @Override
    public Set<String> expandCompositeClosure(String tenantRealm, Collection<String> directRoles) {
        if (directRoles == null || directRoles.isEmpty()) {
            return Set.of();
        }
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                RoleGraphSnapshot snapshot = buildRoleGraphSnapshot(tenantRealm, realmResource);
                Map<String, Collection<RoleRepresentation>> childrenCache = new HashMap<>();
                return expandRolesAgainstSnapshot(realmResource, snapshot, directRoles, childrenCache);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to expand composite roles for realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to resolve composite roles in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Map<String, Set<String>> expandCompositeClosures(
            String tenantRealm, Collection<String> roleNames) {
        Set<String> normalized = normalizeRoles(roleNames);
        if (normalized.isEmpty()) {
            return Map.of();
        }
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                RoleGraphSnapshot snapshot = buildRoleGraphSnapshot(tenantRealm, realmResource);
                Map<String, Collection<RoleRepresentation>> childrenCache = new HashMap<>();
                Map<String, Set<String>> closures = new LinkedHashMap<>(normalized.size());
                for (String roleName : normalized) {
                    closures.put(
                            roleName,
                            expandRolesAgainstSnapshot(realmResource, snapshot, List.of(roleName), childrenCache)
                    );
                }
                return Map.copyOf(closures);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to batch-expand composite roles for realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to resolve composite roles in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public RoleValidationAndClosures validateAndExpandRoles(
            String tenantRealm, Collection<String> rolesToValidate, Collection<String> rolesToExpand) {
        requireRealmName(tenantRealm);
        Set<String> requestedValidation = normalizeRoles(rolesToValidate);
        Set<String> requestedExpansion = normalizeRoles(rolesToExpand);
        if (requestedValidation.isEmpty() && requestedExpansion.isEmpty()) {
            return new RoleValidationAndClosures(Set.of(), Map.of());
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                RoleGraphSnapshot snapshot = buildRoleGraphSnapshot(tenantRealm, realmResource);
                Set<String> missing = validateRoleNamesAgainstSnapshot(requestedValidation, snapshot);

                Map<String, Collection<RoleRepresentation>> childrenCache = new HashMap<>();
                Map<String, Set<String>> closures = new LinkedHashMap<>(requestedExpansion.size());
                for (String roleName : requestedExpansion) {
                    closures.put(
                            roleName,
                            expandRolesAgainstSnapshot(realmResource, snapshot, List.of(roleName), childrenCache)
                    );
                }
                return new RoleValidationAndClosures(missing, closures);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to validate and expand roles in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to validate roles in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Set<String> fetchUserDirectRoles(String tenantRealm, String keycloakSub) {
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return Set.of();
        }
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        String defaultRealmRole = "default-roles-" + tenantRealm;
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                try {
                    UserResource userResource = realmResource.users().get(keycloakSub.trim());
                    RoleMappingResource roleMappings = userResource.roles();
                    MappingsRepresentation allMappings = roleMappings != null ? roleMappings.getAll() : null;
                    if (allMappings == null) {
                        return Set.of();
                    }
                    Set<String> direct = new LinkedHashSet<>();
                    if (allMappings.getRealmMappings() != null) {
                        for (RoleRepresentation rep : allMappings.getRealmMappings()) {
                            if (rep != null && rep.getName() != null && !rep.getName().isBlank()) {
                                String roleName = rep.getName().trim();
                                if (!defaultRealmRole.equals(roleName) && !PROTECTED_DEFAULT_ROLES.contains(roleName)) {
                                    direct.add(roleName);
                                }
                            }
                        }
                    }
                    if (allMappings.getClientMappings() != null) {
                        for (Map.Entry<String, ClientMappingsRepresentation> entry
                                : allMappings.getClientMappings().entrySet()) {
                            ClientMappingsRepresentation cm = entry.getValue();
                            if (cm == null) {
                                continue;
                            }
                            String clientId = (cm.getClient() != null && !cm.getClient().isBlank())
                                    ? cm.getClient().trim()
                                    : entry.getKey();
                            if (!isGovernedClientId(clientId) || cm.getMappings() == null) {
                                continue;
                            }
                            for (RoleRepresentation rep : cm.getMappings()) {
                                if (rep != null && rep.getName() != null && !rep.getName().isBlank()) {
                                    direct.add(rep.getName().trim());
                                }
                            }
                        }
                    }
                    return Set.copyOf(direct);
                } catch (NotFoundException ex) {
                    verifyRealmExists(realmResource, safeRealm);
                    return Set.of();
                }
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to fetch direct user roles in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to fetch direct user roles from Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Set<String> fetchUserEffectiveRoles(String tenantRealm, String keycloakSub) {
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return Set.of();
        }
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                return collectUserEffectiveRoles(realmResource, keycloakSub, safeRealm, null);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to fetch effective user roles in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to fetch user roles from Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    Set<String> collectUserEffectiveRoles(
            RealmResource realmResource,
            String keycloakSub,
            String safeRealm,
            Map<String, Collection<RoleRepresentation>> compositeChildrenCache) {
        return collectUserEffectiveRoles(
                realmResource,
                keycloakSub,
                safeRealm,
                compositeChildrenCache,
                () -> resolveManageableClients(realmResource)
        );
    }

    Set<String> collectUserEffectiveRoles(
            RealmResource realmResource,
            String keycloakSub,
            String safeRealm,
            Map<String, Collection<RoleRepresentation>> compositeChildrenCache,
            java.util.function.Supplier<List<ClientRepresentation>> manageableClientsSupplier) {
        Set<String> expanded = new LinkedHashSet<>();
        Deque<RoleRepresentation> queue = new ArrayDeque<>();
        try {
            UserResource userResource = realmResource.users().get(keycloakSub.trim());
            RoleMappingResource roleMappings = userResource.roles();
            MappingsRepresentation allMappings = roleMappings != null ? roleMappings.getAll() : null;
            if (allMappings != null) {
                enqueueRoleReps(allMappings.getRealmMappings(), queue);
                if (allMappings.getClientMappings() != null) {
                    for (ClientMappingsRepresentation cm : allMappings.getClientMappings().values()) {
                        if (cm != null) {
                            enqueueRoleReps(cm.getMappings(), queue);
                        }
                    }
                }
            }

            if (roleMappings != null) {
                RoleScopeResource realmScope = roleMappings.realmLevel();
                if (realmScope != null) {
                    enqueueRoleReps(safeList(realmScope.listEffective()), queue);
                }
                List<ClientRepresentation> clients = manageableClientsSupplier != null
                        ? manageableClientsSupplier.get()
                        : resolveManageableClients(realmResource);
                for (ClientRepresentation client : clients) {
                    if (client != null && client.getId() != null) {
                        RoleScopeResource clientScope = roleMappings.clientLevel(client.getId());
                        if (clientScope != null) {
                            enqueueRoleReps(safeList(clientScope.listEffective()), queue);
                        }
                    }
                }
            }
        } catch (NotFoundException ex) {
            verifyRealmExists(realmResource, safeRealm);
            return Set.of();
        }

        if (queue.isEmpty()) {
            return Set.of();
        }
        expandBfsFromQueue(realmResource, queue, expanded, compositeChildrenCache);
        return Set.copyOf(expanded);
    }

    @Override
    public void sendActionEmail(String realm, String keycloakSub, List<String> actions, int lifespanSeconds) {
        requireRealmName(realm);
        if (keycloakSub == null || keycloakSub.isBlank()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "keycloakSub must not be blank.");
        }
        if (actions == null || actions.isEmpty()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Action list must not be empty.");
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            executeWithClient(keycloak -> {
                UserResource userRes = keycloak.realm(realm).users().get(keycloakSub.trim());
                userRes.executeActionsEmail(actions, lifespanSeconds);
                return null;
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to send Keycloak action email in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to trigger Keycloak action email in realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public List<KeycloakRoleSummary> listManageableRoles(String tenantRealm) {
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        String defaultRealmRole = "default-roles-" + tenantRealm;
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                List<KeycloakRoleSummary> summaries = new ArrayList<>();

                for (RoleRepresentation role : indexRealmRoles(realmResource).values()) {
                    String roleName = role.getName().trim();
                    if (!defaultRealmRole.equals(roleName) && !PROTECTED_DEFAULT_ROLES.contains(roleName)) {
                        summaries.add(new KeycloakRoleSummary(
                                role.getId(),
                                roleName,
                                role.getDescription(),
                                KeycloakRoleScope.REALM,
                                null,
                                role.isComposite()
                        ));
                    }
                }

                for (ClientRepresentation client : resolveManageableClients(realmResource)) {
                    if (client.getId() == null || client.getClientId() == null) {
                        continue;
                    }
                    String clientId = client.getClientId().trim();
                    for (RoleRepresentation role : indexClientRoles(realmResource, client.getId()).values()) {
                        summaries.add(new KeycloakRoleSummary(
                                role.getId(),
                                role.getName().trim(),
                                role.getDescription(),
                                KeycloakRoleScope.CLIENT,
                                clientId,
                                role.isComposite()
                        ));
                    }
                }

                summaries.sort(Comparator.comparing(KeycloakRoleSummary::scope)
                        .thenComparing(r -> r.clientName() != null ? r.clientName() : "")
                        .thenComparing(KeycloakRoleSummary::name, String.CASE_INSENSITIVE_ORDER));
                return List.copyOf(summaries);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to list Keycloak roles in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to list roles in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public KeycloakRoleSummary createClientRole(
            String tenantRealm, String clientName, String roleName, String description) {
        requireRealmName(tenantRealm);
        if (clientName == null || clientName.isBlank() || roleName == null || roleName.isBlank()) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "clientName and roleName must not be blank.");
        }
        String trimmedClient = clientName.trim();
        String trimmedRole = roleName.trim();
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        String safeClient = ProblemDetailFactory.sanitizeForLog(trimmedClient);
        String safeRole = ProblemDetailFactory.sanitizeForLog(trimmedRole);

        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                ClientsResource clientsResource = realmResource.clients();
                ClientRepresentation clientRep = findExactClientByClientId(clientsResource, trimmedClient);
                if (clientRep == null || clientRep.getId() == null || clientRep.getId().isBlank()) {
                    throw new ApiException(
                            ApiErrorCode.RESOURCE_NOT_FOUND,
                            "Keycloak client '" + safeClient + "' was not found in realm '" + safeRealm + "'."
                    );
                }

                ClientResource clientResource = clientsResource.get(clientRep.getId());
                RolesResource rolesResource = clientResource != null ? clientResource.roles() : null;
                if (rolesResource == null) {
                    throw new ApiException(
                            ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak client '" + safeClient + "' roles resource is unavailable."
                    );
                }

                try {
                    RoleRepresentation existing = rolesResource.get(trimmedRole).toRepresentation();
                    if (existing != null) {
                        throw new ApiException(
                                ApiErrorCode.DUPLICATE_RESOURCE,
                                "Role '" + safeRole + "' already exists on client '" + safeClient + "'."
                        );
                    }
                } catch (NotFoundException ignored) {
                    // Expected when role does not yet exist
                }

                RoleRepresentation newRole = new RoleRepresentation();
                newRole.setName(trimmedRole);
                newRole.setDescription(normalizeLocale(description));
                newRole.setComposite(false);

                try {
                    rolesResource.create(newRole);
                } catch (WebApplicationException webEx) {
                    int status = webEx.getResponse() != null ? webEx.getResponse().getStatus() : 502;
                    if (status == Response.Status.CONFLICT.getStatusCode()) {
                        throw new ApiException(
                                ApiErrorCode.DUPLICATE_RESOURCE,
                                "Role '" + safeRole + "' already exists on client '" + safeClient + "'."
                        );
                    }
                    if (status == Response.Status.NOT_FOUND.getStatusCode()) {
                        throw new ApiException(
                                ApiErrorCode.RESOURCE_NOT_FOUND,
                                "Keycloak client '" + safeClient + "' was not found in realm '" + safeRealm + "'."
                        );
                    }
                    throw webEx;
                }

                RoleRepresentation created = null;
                try {
                    created = rolesResource.get(trimmedRole).toRepresentation();
                } catch (NotFoundException ignored) {
                    // Fallback to requested attributes if immediate read returns not found
                }
                return new KeycloakRoleSummary(
                        created != null ? created.getId() : null,
                        trimmedRole,
                        created != null ? created.getDescription() : newRole.getDescription(),
                        KeycloakRoleScope.CLIENT,
                        clientRep.getClientId(),
                        false
                );
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to create role '{}' on client '{}' in realm '{}': {}",
                    safeRole, safeClient, safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to create role in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Set<String> findMissingRoleNames(String tenantRealm, Collection<String> roleNames) {
        requireRealmName(tenantRealm);
        Set<String> requested = normalizeRoles(roleNames);
        if (requested.isEmpty()) {
            return Set.of();
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                RoleGraphSnapshot snapshot = buildRoleGraphSnapshot(tenantRealm, realmResource);
                return validateRoleNamesAgainstSnapshot(requested, snapshot);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to validate role existence in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to validate roles in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public KeycloakGroupInspection inspectGroupWithAncestors(String tenantRealm, String groupId) {
        requireRealmName(tenantRealm);
        if (groupId == null || groupId.isBlank()) {
            throw new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "Keycloak group was not found.");
        }
        String trimmedGroupId = groupId.trim();
        return inspectGroupsWithAncestors(tenantRealm, List.of(trimmedGroupId)).get(trimmedGroupId);
    }

    @Override
    public Map<String, KeycloakGroupInspection> inspectGroupsWithAncestors(
            String tenantRealm, Collection<String> groupIds) {
        requireRealmName(tenantRealm);
        Set<String> requestedIds = normalizeRoles(groupIds);
        if (requestedIds.isEmpty()) {
            return Map.of();
        }
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                GroupsResource groupsResource = realmResource.groups();
                if (groupsResource == null) {
                    throw new ApiException(
                            ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak groups resource is unavailable in realm '" + safeRealm + "'."
                    );
                }

                LazyGroupInspectionContext ctx = new LazyGroupInspectionContext(realmResource, groupsResource);
                Map<String, KeycloakGroupInspection> results = new LinkedHashMap<>(requestedIds.size());

                for (String groupId : requestedIds) {
                    String safeGroup = ProblemDetailFactory.sanitizeForLog(groupId);
                    GroupRepresentation targetRep = ctx.fetchGroupOrThrowNotFound(groupId, safeGroup);

                    Set<String> visitedGroupIds = new LinkedHashSet<>();
                    visitedGroupIds.add(groupId);
                    List<String> ancestorIds = new ArrayList<>();
                    Set<String> directAndInheritedRoles = new LinkedHashSet<>();
                    Deque<RoleRepresentation> expansionQueue = new ArrayDeque<>();

                    GroupRepresentation current = targetRep;
                    while (current != null) {
                        String currentId = current.getId() != null ? current.getId().trim() : null;
                        if (currentId != null && !currentId.isBlank()) {
                            ctx.collectGroupDirectRoles(
                                    currentId, directAndInheritedRoles, expansionQueue);
                        }

                        GroupRepresentation parent = ctx.resolveParentGroup(current, visitedGroupIds);
                        if (parent == null || parent.getId() == null || parent.getId().isBlank()) {
                            break;
                        }
                        ancestorIds.add(parent.getId().trim());
                        current = parent;
                    }

                    Set<String> effectiveExpanded = new LinkedHashSet<>(directAndInheritedRoles);
                    expandBfsFromQueue(realmResource, expansionQueue, effectiveExpanded, ctx.compositeChildrenCache);

                    results.put(groupId, new KeycloakGroupInspection(
                            groupId,
                            targetRep.getName(),
                            targetRep.getPath(),
                            ancestorIds,
                            directAndInheritedRoles,
                            effectiveExpanded
                    ));
                }
                return Map.copyOf(results);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to inspect groups in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to inspect group in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Set<String> fetchUserGroupIds(String tenantRealm, String keycloakSub) {
        if (keycloakSub == null || keycloakSub.isBlank()) {
            return Set.of();
        }
        requireRealmName(tenantRealm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(tenantRealm);
        try {
            return executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(tenantRealm);
                try {
                    UserResource userResource = realmResource.users().get(keycloakSub.trim());
                    List<GroupRepresentation> groups = safeList(userResource.groups());
                    Set<String> groupIds = new LinkedHashSet<>();
                    for (GroupRepresentation group : groups) {
                        if (group != null && group.getId() != null && !group.getId().isBlank()) {
                            groupIds.add(group.getId().trim());
                        }
                    }
                    return Set.copyOf(groupIds);
                } catch (NotFoundException ex) {
                    verifyRealmExists(realmResource, safeRealm);
                    return Set.of();
                }
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to fetch user group memberships in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to fetch user groups from Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    @PreDestroy
    public void close() {
        revocationExecutor.shutdown();
        try {
            if (!revocationExecutor.awaitTermination(2, TimeUnit.SECONDS)) {
                revocationExecutor.shutdownNow();
            }
        } catch (InterruptedException ex) {
            revocationExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        Keycloak existingShared;
        Keycloak existingRevoke;
        synchronized (clientLock) {
            existingShared = sharedClient;
            sharedClient = null;
            existingRevoke = revocationClient;
            revocationClient = null;
            revocationClientTimeoutMs = -1L;
        }
        if (existingRevoke != null && existingRevoke != existingShared) {
            existingRevoke.close();
        }
        if (existingShared != null) {
            existingShared.close();
        }
    }

    private ReconcileResult updateExistingUser(
            String realm,
            RealmResource realmResource,
            UsersResource usersResource,
            UserRepresentation existing,
            UserReconcilePayload payload,
            String safeRealm) {
        long kcVersion = parseSyncVersion(existing.getAttributes());
        if (kcVersion > payload.syncVersion()) {
            log.info("Fenced stale Keycloak reconciliation in realm '{}': kcVersion={} > payloadVersion={}",
                    safeRealm, kcVersion, payload.syncVersion());
            return new ReconcileResult(existing.getId(), true);
        }

        existing.setEnabled(payload.status() == UserStatus.ACTIVE);
        if (payload.identitySource() == IdentitySource.KEYCLOAK_LOCAL) {
            existing.setFirstName(payload.firstName());
            existing.setLastName(payload.lastName());
            String previousEmail = existing.getEmail();
            if (payload.emailId() != null
                    && (previousEmail == null || !previousEmail.equalsIgnoreCase(payload.emailId()))) {
                // A changed address has not been verified by its owner yet
                existing.setEmailVerified(false);
            }
            existing.setEmail(payload.emailId());
        }

        Map<String, List<String>> attrs = existing.getAttributes() != null
                ? new LinkedHashMap<>(existing.getAttributes())
                : new LinkedHashMap<>();
        applyManagedAttributes(attrs, payload);
        existing.setAttributes(attrs);

        UserResource userRes = usersResource.get(existing.getId());
        userRes.update(existing);

        if (payload.desiredRoles() != null) {
            convergeRoles(realm, realmResource, userRes, payload.desiredRoles());
        }
        if (payload.desiredGroups() != null) {
            convergeGroups(realmResource, userRes, payload.desiredGroups(), safeRealm);
        }
        if (requiresSessionLogout(payload.status())) {
            userRes.logout();
        }
        return new ReconcileResult(existing.getId(), false);
    }

    private static UserRepresentation buildNewUserRepresentation(UserReconcilePayload payload) {
        UserRepresentation newUser = new UserRepresentation();
        newUser.setUsername(payload.userName());
        newUser.setEmail(payload.emailId());
        newUser.setEnabled(payload.status() == UserStatus.ACTIVE);
        newUser.setFirstName(payload.firstName());
        newUser.setLastName(payload.lastName());
        // Never set credentials / plaintext passwords
        Map<String, List<String>> attrs = new LinkedHashMap<>();
        applyManagedAttributes(attrs, payload);
        newUser.setAttributes(attrs);
        return newUser;
    }

    private static void applyManagedAttributes(Map<String, List<String>> attrs, UserReconcilePayload payload) {
        setOrRemoveManagedAttribute(attrs, ATTR_AWGMENT_STATUS,
                payload.status() != null ? payload.status().name() : null);
        setOrRemoveManagedAttribute(attrs, ATTR_USER_ID, String.valueOf(payload.userId()));
        setOrRemoveManagedAttribute(attrs, ATTR_AWGMENT_SYNC_VERSION, String.valueOf(payload.syncVersion()));
        setOrRemoveManagedAttribute(attrs, ATTR_LOCALE, normalizeLocale(payload.locale()));
    }

    static void setOrRemoveManagedAttribute(Map<String, List<String>> attrs, String key, String value) {
        if (value == null || value.isBlank()) {
            attrs.remove(key);
        } else {
            attrs.put(key, List.of(value.trim()));
        }
    }

    private String createUserInKeycloak(
            UsersResource usersResource,
            UserRepresentation newUser,
            UserReconcilePayload payload) {
        try (Response response = usersResource.create(newUser)) {
            int statusCode = response.getStatus();
            if (statusCode == Response.Status.CONFLICT.getStatusCode()) {
                return null;
            }
            if (statusCode < 200 || statusCode >= 300) {
                throw new ApiException(
                        ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                        "Keycloak user create failed for userId=" + payload.userId() + " with HTTP " + statusCode
                );
            }
            return CreatedResponseUtil.getCreatedId(response);
        }
    }

    private UserRepresentation findExistingUser(UsersResource usersResource, UserReconcilePayload payload) {
        if (payload.keycloakSub() != null && !payload.keycloakSub().isBlank()) {
            try {
                UserRepresentation bySub = usersResource.get(payload.keycloakSub().trim()).toRepresentation();
                if (bySub != null) {
                    return bySub;
                }
            } catch (NotFoundException ignored) {
                return null;
            }
            return null;
        }
        return isUnboundLocalUser(payload) ? findAdoptableByUsername(usersResource, payload) : null;
    }

    /**
     * Looks up an unbound local user's Keycloak account by exact username and only allows adopting it when it is
     * provably ours or provably blank. An account is adoptable when its {@code userId} attribute equals this Awgment
     * user (created by us, e.g. a lost create response or 409 race), or when it has no {@code userId}, no credentials
     * and no federated identity links. Anything else (another Awgment user's account, or a pre-registered account with
     * a password / IdP link) is refused, preventing pre-account takeover via username squatting.
     */
    private UserRepresentation findAdoptableByUsername(UsersResource usersResource, UserReconcilePayload payload) {
        UserRepresentation candidate = findByExactUsername(usersResource, payload.userName());
        if (candidate == null) {
            return null;
        }
        String owner = firstAttribute(candidate.getAttributes(), ATTR_USER_ID);
        if (owner != null) {
            if (owner.equals(String.valueOf(payload.userId()))) {
                return candidate;
            }
            throw adoptionRefused(payload, "it is bound to a different Awgment user");
        }
        UserResource candidateRes = usersResource.get(candidate.getId());
        if (!safeList(candidateRes.credentials()).isEmpty()) {
            throw adoptionRefused(payload, "it already has credentials");
        }
        if (!safeList(candidateRes.getFederatedIdentity()).isEmpty()) {
            throw adoptionRefused(payload, "it is linked to an external identity provider");
        }
        return candidate;
    }

    private static ApiException adoptionRefused(UserReconcilePayload payload, String reason) {
        log.warn("Refusing to adopt pre-existing Keycloak account for userId={}: {}", payload.userId(), reason);
        return new ApiException(
                ApiErrorCode.DUPLICATE_RESOURCE,
                "A Keycloak account with this username already exists and cannot be adopted because " + reason
                        + ". Remove or rename the Keycloak account, or choose another username."
        );
    }

    private static String firstAttribute(Map<String, List<String>> attributes, String key) {
        if (attributes == null) {
            return null;
        }
        List<String> values = attributes.get(key);
        if (values == null || values.isEmpty() || values.getFirst() == null || values.getFirst().isBlank()) {
            return null;
        }
        return values.getFirst().trim();
    }

    private static boolean isUnboundLocalUser(UserReconcilePayload payload) {
        return payload.identitySource() == IdentitySource.KEYCLOAK_LOCAL
                && (payload.keycloakSub() == null || payload.keycloakSub().isBlank());
    }

    private static UserRepresentation findByExactUsername(UsersResource usersResource, String userName) {
        if (userName == null || userName.isBlank()) {
            return null;
        }
        List<UserRepresentation> matches = usersResource.searchByUsername(userName.trim(), true);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        for (UserRepresentation candidate : matches) {
            if (candidate != null && candidate.getUsername() != null
                    && candidate.getUsername().equalsIgnoreCase(userName.trim())) {
                return candidate;
            }
        }
        return null;
    }

    private void convergeRoles(
            String realm,
            RealmResource realmResource,
            UserResource userRes,
            List<String> desiredRoles) {
        convergeRoleMappings(realm, realmResource, userRes.roles(), desiredRoles);
    }

    void convergeRoleMappings(
            String realm,
            RealmResource realmResource,
            RoleMappingResource roleMappings,
            Collection<String> desiredRoles) {
        if (roleMappings == null) {
            return;
        }

        Set<String> desiredSet = normalizeRoles(desiredRoles);
        Set<String> remainingDesired = new LinkedHashSet<>(desiredSet);
        List<ClientRepresentation> manageableClients = resolveManageableClients(realmResource);
        MappingsRepresentation currentAll = null;
        if (manageableClients.size() > 1 || (manageableClients.size() == 1
                && !isTrustedClientId(manageableClients.getFirst().getClientId()))) {
            currentAll = roleMappings.getAll();
        }

        for (ClientRepresentation client : manageableClients) {
            if (client == null || client.getId() == null) {
                continue;
            }
            String clientUuid = client.getId();
            String clientId = client.getClientId();
            boolean isTrustedClient = isTrustedClientId(clientId);
            boolean hasCurrentForClient = currentAll != null
                    && currentAll.getClientMappings() != null
                    && clientId != null
                    && currentAll.getClientMappings().containsKey(clientId);
            if (!isTrustedClient && remainingDesired.isEmpty() && !hasCurrentForClient) {
                continue;
            }

            Map<String, RoleRepresentation> availableClientRoles = indexClientRoles(realmResource, clientUuid);
            boolean hasDesiredForClient = remainingDesired.stream().anyMatch(availableClientRoles::containsKey);
            if (!isTrustedClient && !hasDesiredForClient && !hasCurrentForClient) {
                continue;
            }

            RoleScopeResource clientScope = roleMappings.clientLevel(clientUuid);
            if (clientScope == null) {
                continue;
            }
            List<RoleRepresentation> currentClientRoles = safeList(clientScope.listAll());
            Set<String> currentClientNames = currentClientRoles.stream()
                    .map(RoleRepresentation::getName)
                    .filter(Objects::nonNull)
                    .collect(Collectors.toSet());

            List<RoleRepresentation> clientToAdd = new ArrayList<>();
            for (String roleName : remainingDesired) {
                RoleRepresentation rep = availableClientRoles.get(roleName);
                if (rep != null && !currentClientNames.contains(roleName)) {
                    clientToAdd.add(rep);
                }
            }
            // Claim every matched role in this higher-precedence client so downstream clients / realm never double-assign
            remainingDesired.removeIf(availableClientRoles::containsKey);

            List<RoleRepresentation> clientToRemove = new ArrayList<>();
            for (RoleRepresentation current : currentClientRoles) {
                if (current.getName() != null && !desiredSet.contains(current.getName())) {
                    clientToRemove.add(current);
                }
            }
            if (!clientToAdd.isEmpty()) {
                clientScope.add(clientToAdd);
            }
            if (!clientToRemove.isEmpty()) {
                clientScope.remove(clientToRemove);
            }
        }

        Map<String, RoleRepresentation> availableRealmRoles = indexRealmRoles(realmResource);
        String defaultRealmRole = "default-roles-" + realm;
        RoleScopeResource realmScope = roleMappings.realmLevel();
        if (realmScope == null) {
            return;
        }
        List<RoleRepresentation> currentRealmRoles = safeList(realmScope.listAll());
        Set<String> currentRealmNames = currentRealmRoles.stream()
                .map(RoleRepresentation::getName)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());

        List<RoleRepresentation> realmToAdd = new ArrayList<>();
        for (String roleName : remainingDesired) {
            if (!currentRealmNames.contains(roleName)
                    && !defaultRealmRole.equals(roleName)
                    && !PROTECTED_DEFAULT_ROLES.contains(roleName)) {
                RoleRepresentation rep = availableRealmRoles.get(roleName);
                if (rep != null) {
                    realmToAdd.add(rep);
                }
            }
        }
        List<RoleRepresentation> realmToRemove = new ArrayList<>();
        for (RoleRepresentation current : currentRealmRoles) {
            String name = current.getName();
            if (name != null
                    && !defaultRealmRole.equals(name)
                    && !PROTECTED_DEFAULT_ROLES.contains(name)
                    && !desiredSet.contains(name)) {
                realmToRemove.add(current);
            }
        }
        if (!realmToAdd.isEmpty()) {
            realmScope.add(realmToAdd);
        }
        if (!realmToRemove.isEmpty()) {
            realmScope.remove(realmToRemove);
        }
    }

    private static void convergeGroups(
            RealmResource realmResource,
            UserResource userRes,
            List<String> desiredGroups,
            String safeRealm) {
        Set<String> desiredIds = normalizeRoles(desiredGroups);
        List<GroupRepresentation> currentGroups = safeList(userRes.groups());
        Set<String> currentIds = new LinkedHashSet<>();
        for (GroupRepresentation group : currentGroups) {
            if (group != null && group.getId() != null && !group.getId().isBlank()) {
                currentIds.add(group.getId().trim());
            }
        }
        for (String groupId : desiredIds) {
            if (!currentIds.contains(groupId)) {
                try {
                    userRes.joinGroup(groupId);
                } catch (NotFoundException ex) {
                    verifyRealmExists(realmResource, safeRealm);
                    if (userRes.toRepresentation() == null) {
                        throw ex;
                    }
                    log.info("Skipped joinGroup('{}') during user reconciliation in realm '{}' "
                                    + "because target group no longer exists in Keycloak.",
                            ProblemDetailFactory.sanitizeForLog(groupId), safeRealm);
                }
            }
        }
        for (String groupId : currentIds) {
            if (!desiredIds.contains(groupId)) {
                try {
                    userRes.leaveGroup(groupId);
                } catch (NotFoundException ignored) {
                    // Group removed concurrently in Keycloak; user is already detached
                }
            }
        }
    }

    private static ClientRepresentation findExactClientByClientId(
            ClientsResource clientsResource, String clientName) {
        if (clientsResource == null) {
            return null;
        }
        List<ClientRepresentation> matches = clientsResource.findByClientId(clientName);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        for (ClientRepresentation candidate : matches) {
            if (candidate != null && candidate.getClientId() != null
                    && candidate.getClientId().trim().equals(clientName)) {
                return candidate;
            }
        }
        return null;
    }

    static GroupRepresentation fetchGroupOrThrowNotFound(
            GroupsResource groupsResource, String groupId, String safeGroupId) {
        try {
            GroupResource groupResource = groupsResource.group(groupId);
            GroupRepresentation rep = groupResource != null ? groupResource.toRepresentation() : null;
            if (rep == null) {
                throw new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Keycloak group '" + safeGroupId + "' was not found."
                );
            }
            return rep;
        } catch (NotFoundException ex) {
            throw new ApiException(
                    ApiErrorCode.RESOURCE_NOT_FOUND,
                    "Keycloak group '" + safeGroupId + "' was not found."
            );
        }
    }

    static String extractParentPath(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        String normalized = path.trim();
        int lastSlash = normalized.lastIndexOf('/');
        if (lastSlash <= 0) {
            return null;
        }
        return normalized.substring(0, lastSlash);
    }

    private boolean isTrustedClientId(String clientId) {
        return clientId != null && trustedClientId.equalsIgnoreCase(clientId.trim());
    }

    private boolean isGovernedClientId(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return false;
        }
        String trimmed = clientId.trim();
        if (BUILTIN_KEYCLOAK_CLIENTS.contains(trimmed.toLowerCase(Locale.ROOT))) {
            return false;
        }
        if (trustedClientId.equalsIgnoreCase(trimmed)) {
            return true;
        }
        if (securityProperties == null || securityProperties.getManageableClients() == null) {
            return false;
        }
        for (String allowed : securityProperties.getManageableClients()) {
            if (allowed != null && allowed.trim().equalsIgnoreCase(trimmed)) {
                return true;
            }
        }
        return false;
    }

    private int clientOrderIndex(String clientId) {
        if (clientId == null || securityProperties == null || securityProperties.getManageableClients() == null) {
            return Integer.MAX_VALUE;
        }
        String trimmed = clientId.trim();
        List<String> configured = securityProperties.getManageableClients();
        for (int i = 0; i < configured.size(); i++) {
            String item = configured.get(i);
            if (item != null && item.trim().equalsIgnoreCase(trimmed)) {
                return i;
            }
        }
        return Integer.MAX_VALUE;
    }

    List<ClientRepresentation> resolveManageableClients(RealmResource realmResource) {
        ClientsResource clientsResource = realmResource.clients();
        if (clientsResource == null) {
            return List.of();
        }
        List<ClientRepresentation> allClients = safeList(clientsResource.findAll());
        List<ClientRepresentation> governed = new ArrayList<>();
        if (!allClients.isEmpty()) {
            for (ClientRepresentation client : allClients) {
                if (client == null || client.getId() == null || client.getId().isBlank()) {
                    continue;
                }
                if (isGovernedClientId(client.getClientId())) {
                    governed.add(client);
                }
            }
        } else {
            Set<String> candidateIds = new LinkedHashSet<>();
            candidateIds.add(trustedClientId);
            if (securityProperties != null && securityProperties.getManageableClients() != null) {
                for (String allowed : securityProperties.getManageableClients()) {
                    if (allowed != null && !allowed.isBlank()
                            && !BUILTIN_KEYCLOAK_CLIENTS.contains(allowed.trim().toLowerCase(Locale.ROOT))) {
                        candidateIds.add(allowed.trim());
                    }
                }
            }
            for (String candidateId : candidateIds) {
                ClientRepresentation exact = findExactClientByClientId(clientsResource, candidateId);
                if (exact == null && trustedClientId.equalsIgnoreCase(candidateId)) {
                    List<ClientRepresentation> found = clientsResource.findByClientId(candidateId);
                    if (found != null && !found.isEmpty() && found.getFirst() != null
                            && found.getFirst().getId() != null && !found.getFirst().getId().isBlank()) {
                        exact = found.getFirst();
                    }
                }
                if (exact != null && exact.getId() != null && !exact.getId().isBlank()) {
                    governed.add(exact);
                }
            }
        }
        governed.sort(Comparator
                .<ClientRepresentation, Boolean>comparing(c -> !isTrustedClientId(c.getClientId()))
                .thenComparingInt(c -> clientOrderIndex(c.getClientId())));
        return governed;
    }

    private RoleGraphSnapshot buildRoleGraphSnapshot(String tenantRealm, RealmResource realmResource) {
        Map<String, RoleRepresentation> realmRoles = indexRealmRoles(realmResource);
        List<ClientRepresentation> clients = resolveManageableClients(realmResource);
        Map<String, List<RoleRepresentation>> allClientRoles = new LinkedHashMap<>();
        Map<String, Integer> roleScopeCounts = new LinkedHashMap<>();
        String defaultRealmRole = "default-roles-" + tenantRealm;

        for (String realmRoleName : realmRoles.keySet()) {
            if (!defaultRealmRole.equals(realmRoleName) && !PROTECTED_DEFAULT_ROLES.contains(realmRoleName)) {
                roleScopeCounts.merge(realmRoleName, 1, Integer::sum);
            }
        }
        for (ClientRepresentation client : clients) {
            if (client.getId() == null) {
                continue;
            }
            Map<String, RoleRepresentation> clientRoles = indexClientRoles(realmResource, client.getId());
            for (Map.Entry<String, RoleRepresentation> entry : clientRoles.entrySet()) {
                allClientRoles.computeIfAbsent(entry.getKey(), ignored -> new ArrayList<>(1)).add(entry.getValue());
                roleScopeCounts.merge(entry.getKey(), 1, Integer::sum);
            }
        }

        Set<String> colliding = new LinkedHashSet<>();
        Set<String> known = new LinkedHashSet<>();
        for (Map.Entry<String, Integer> entry : roleScopeCounts.entrySet()) {
            known.add(entry.getKey());
            if (entry.getValue() > 1) {
                colliding.add(entry.getKey());
            }
        }
        return new RoleGraphSnapshot(realmRoles, allClientRoles, colliding, known);
    }

    private static Set<String> validateRoleNamesAgainstSnapshot(
            Set<String> requested, RoleGraphSnapshot snapshot) {
        Set<String> ambiguous = new LinkedHashSet<>();
        Set<String> missing = new LinkedHashSet<>();
        for (String role : requested) {
            if (snapshot.collidingRoleNames().contains(role)) {
                ambiguous.add(role);
            } else if (!snapshot.knownGovernedRoleNames().contains(role)) {
                missing.add(role);
            }
        }
        if (!ambiguous.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Ambiguous Keycloak role name(s) present in multiple governed scopes: "
                            + ProblemDetailFactory.sanitizeForLog(String.join(", ", ambiguous))
            );
        }
        return Set.copyOf(missing);
    }

    private static Set<String> expandRolesAgainstSnapshot(
            RealmResource realmResource,
            RoleGraphSnapshot snapshot,
            Collection<String> directRoles,
            Map<String, Collection<RoleRepresentation>> childrenCache) {
        Set<String> expanded = new LinkedHashSet<>();
        Deque<RoleRepresentation> queue = new ArrayDeque<>();
        for (String rawRole : directRoles) {
            if (rawRole == null || rawRole.isBlank()) {
                continue;
            }
            String roleName = rawRole.trim();
            expanded.add(roleName);
            List<RoleRepresentation> clientRoleMatches = snapshot.allClientRoles().get(roleName);
            if (clientRoleMatches != null) {
                queue.addAll(clientRoleMatches);
            }
            RoleRepresentation realmRole = snapshot.realmRoles().get(roleName);
            if (realmRole != null) {
                queue.add(realmRole);
            }
        }
        expandBfsFromQueue(realmResource, queue, expanded, childrenCache);
        return Set.copyOf(expanded);
    }

    private record RoleGraphSnapshot(
            Map<String, RoleRepresentation> realmRoles,
            Map<String, List<RoleRepresentation>> allClientRoles,
            Set<String> collidingRoleNames,
            Set<String> knownGovernedRoleNames
    ) {
    }

    LazyGroupInspectionContext newGroupInspectionContext(RealmResource realmResource, GroupsResource groupsResource) {
        return new LazyGroupInspectionContext(realmResource, groupsResource);
    }

    final class LazyGroupInspectionContext {
        final RealmResource realmResource;
        final GroupsResource groupsResource;
        final Map<String, GroupRepresentation> groupRepCache = new HashMap<>();
        final Map<String, List<RoleRepresentation>> groupDirectRolesCache = new HashMap<>();
        final Map<String, Collection<RoleRepresentation>> compositeChildrenCache = new HashMap<>();
        private List<ClientRepresentation> manageableClients;
        private Map<String, RoleRepresentation> realmRoles;
        private Map<String, List<RoleRepresentation>> allClientRoles;

        LazyGroupInspectionContext(RealmResource realmResource, GroupsResource groupsResource) {
            this.realmResource = realmResource;
            this.groupsResource = groupsResource;
        }

        GroupRepresentation fetchGroupOrThrowNotFound(String groupId, String safeGroupId) {
            GroupRepresentation cached = groupRepCache.get(groupId);
            if (cached != null) {
                return cached;
            }
            GroupRepresentation fetched = KeycloakAdminUserSyncClient.fetchGroupOrThrowNotFound(
                    groupsResource, groupId, safeGroupId);
            groupRepCache.put(groupId, fetched);
            return fetched;
        }

        GroupRepresentation resolveParentGroup(
                GroupRepresentation current, Set<String> visitedGroupIds) {
            String parentId = current.getParentId();
            if (parentId != null && !parentId.isBlank()) {
                String trimmedParentId = parentId.trim();
                if (!visitedGroupIds.add(trimmedParentId)) {
                    return null;
                }
                GroupRepresentation cached = groupRepCache.get(trimmedParentId);
                if (cached != null) {
                    return cached;
                }
                GroupResource parentRes = groupsResource.group(trimmedParentId);
                GroupRepresentation parentRep = parentRes != null ? parentRes.toRepresentation() : null;
                if (parentRep != null) {
                    groupRepCache.put(trimmedParentId, parentRep);
                }
                return parentRep;
            }
            String parentPath = extractParentPath(current.getPath());
            if (parentPath == null) {
                return null;
            }
            try {
                GroupRepresentation parentByPath = realmResource.getGroupByPath(parentPath);
                if (parentByPath == null || parentByPath.getId() == null || parentByPath.getId().isBlank()) {
                    return null;
                }
                String resolvedId = parentByPath.getId().trim();
                if (!visitedGroupIds.add(resolvedId)) {
                    return null;
                }
                groupRepCache.putIfAbsent(resolvedId, parentByPath);
                return parentByPath;
            } catch (NotFoundException ignored) {
                return null;
            }
        }

        void collectGroupDirectRoles(
                String groupId,
                Set<String> directRoles,
                Deque<RoleRepresentation> expansionQueue) {
            List<RoleRepresentation> collected = groupDirectRolesCache.get(groupId);
            if (collected == null) {
                collected = fetchGroupRoleMappings(groupsResource.group(groupId));
                groupDirectRolesCache.put(groupId, collected);
            }
            for (RoleRepresentation rep : collected) {
                if (rep == null || rep.getName() == null || rep.getName().isBlank()) {
                    continue;
                }
                String roleName = rep.getName().trim();
                directRoles.add(roleName);
                expansionQueue.add(rep);
                if (rep.getId() == null) {
                    ensureRoleFallbackMapsLoaded();
                    RoleRepresentation realmMatch = realmRoles.get(roleName);
                    if (realmMatch != null) {
                        expansionQueue.add(realmMatch);
                    }
                    List<RoleRepresentation> clientMatches = allClientRoles.get(roleName);
                    if (clientMatches != null) {
                        expansionQueue.addAll(clientMatches);
                    }
                }
            }
        }

        private List<RoleRepresentation> fetchGroupRoleMappings(GroupResource groupResource) {
            return KeycloakAdminUserSyncClient.this.fetchGroupRoleMappings(
                    groupResource, this::ensureManageableClients);
        }

        List<ClientRepresentation> ensureManageableClients() {
            if (manageableClients == null) {
                manageableClients = resolveManageableClients(realmResource);
            }
            return manageableClients;
        }

        private void ensureRoleFallbackMapsLoaded() {
            if (realmRoles == null) {
                realmRoles = indexRealmRoles(realmResource);
            }
            if (allClientRoles == null) {
                allClientRoles = indexAllClientRoles(realmResource);
            }
        }
    }

    List<RoleRepresentation> fetchGroupRoleMappings(
            GroupResource groupResource,
            java.util.function.Supplier<List<ClientRepresentation>> manageableClientsSupplier) {
        if (groupResource == null) {
            return List.of();
        }
        RoleMappingResource roleMappings = groupResource.roles();
        if (roleMappings == null) {
            return List.of();
        }
        List<RoleRepresentation> collected = new ArrayList<>();
        MappingsRepresentation allMappings = roleMappings.getAll();
        if (allMappings != null) {
            if (allMappings.getRealmMappings() != null) {
                collected.addAll(allMappings.getRealmMappings());
            }
            if (allMappings.getClientMappings() != null) {
                for (ClientMappingsRepresentation cm : allMappings.getClientMappings().values()) {
                    if (cm != null && cm.getMappings() != null) {
                        collected.addAll(cm.getMappings());
                    }
                }
            }
        } else {
            RoleScopeResource realmScope = roleMappings.realmLevel();
            if (realmScope != null) {
                collected.addAll(safeList(realmScope.listAll()));
            }
            for (ClientRepresentation client : manageableClientsSupplier.get()) {
                if (client != null && client.getId() != null) {
                    RoleScopeResource clientScope = roleMappings.clientLevel(client.getId());
                    if (clientScope != null) {
                        collected.addAll(safeList(clientScope.listAll()));
                    }
                }
            }
        }
        return collected;
    }

    Map<String, List<RoleRepresentation>> indexAllClientRoles(RealmResource realmResource) {
        List<ClientRepresentation> clients = resolveManageableClients(realmResource);
        if (clients.isEmpty()) {
            return Map.of();
        }
        Map<String, List<RoleRepresentation>> indexed = new LinkedHashMap<>();
        for (ClientRepresentation client : clients) {
            if (client.getId() == null) {
                continue;
            }
            Map<String, RoleRepresentation> clientRoles = indexClientRoles(realmResource, client.getId());
            for (Map.Entry<String, RoleRepresentation> entry : clientRoles.entrySet()) {
                indexed.computeIfAbsent(entry.getKey(), ignored -> new ArrayList<>(1)).add(entry.getValue());
            }
        }
        return indexed;
    }

    private Map<String, RoleRepresentation> indexClientRoles(RealmResource realmResource, String clientUuid) {
        ClientsResource clientsResource = realmResource.clients();
        if (clientsResource == null) {
            return Map.of();
        }
        ClientResource clientResource = clientsResource.get(clientUuid);
        if (clientResource == null || clientResource.roles() == null) {
            return Map.of();
        }
        return indexRolesByName(clientResource.roles().list());
    }

    static Map<String, RoleRepresentation> indexRealmRoles(RealmResource realmResource) {
        RolesResource rolesResource = realmResource.roles();
        if (rolesResource == null) {
            return Map.of();
        }
        return indexRolesByName(rolesResource.list());
    }

    private static Map<String, RoleRepresentation> indexRolesByName(List<RoleRepresentation> roles) {
        if (roles == null || roles.isEmpty()) {
            return Map.of();
        }
        Map<String, RoleRepresentation> map = new LinkedHashMap<>(roles.size());
        for (RoleRepresentation role : roles) {
            if (role != null && role.getName() != null && !role.getName().isBlank()) {
                map.put(role.getName().trim(), role);
            }
        }
        return map;
    }

    static void verifyRealmExists(RealmResource realmResource, String safeRealm) {
        try {
            realmResource.toRepresentation();
        } catch (NotFoundException realmNotFound) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak realm '" + safeRealm + "' was not found."
            );
        }
    }

    private static void expandBfsFromQueue(
            RealmResource realmResource,
            Deque<RoleRepresentation> queue,
            Set<String> expanded) {
        expandBfsFromQueue(realmResource, queue, expanded, null);
    }

    static void expandBfsFromQueue(
            RealmResource realmResource,
            Deque<RoleRepresentation> queue,
            Set<String> expanded,
            Map<String, Collection<RoleRepresentation>> childrenCache) {
        Set<String> visitedCompositeIds = new HashSet<>();
        while (!queue.isEmpty()) {
            RoleRepresentation role = queue.poll();
            if (role.getName() != null && !role.getName().isBlank()) {
                expanded.add(role.getName().trim());
            }
            if (role.isComposite() && role.getId() != null && visitedCompositeIds.add(role.getId())
                    && realmResource.rolesById() != null) {
                try {
                    Collection<RoleRepresentation> children = childrenCache != null
                            ? childrenCache.get(role.getId())
                            : null;
                    if (children == null) {
                        Set<RoleRepresentation> fetched = realmResource.rolesById().getRoleComposites(role.getId());
                        children = fetched != null ? fetched : Set.of();
                        if (childrenCache != null) {
                            childrenCache.put(role.getId(), children);
                        }
                    }
                    enqueueRoleReps(children, queue);
                } catch (NotFoundException ignored) {
                    // Composite role disappeared concurrently; skip cleanly
                }
            }
        }
    }

    private static void enqueueRoleReps(Collection<RoleRepresentation> reps, Deque<RoleRepresentation> queue) {
        if (reps == null || reps.isEmpty()) {
            return;
        }
        for (RoleRepresentation rep : reps) {
            if (rep != null) {
                queue.add(rep);
            }
        }
    }

    private void recordRevocationFailureMetric(String realm, String safeRealm, Exception ex) {
        if (meterRegistry != null) {
            meterRegistry.counter(REVOCATION_FAILED_METRIC, "tenant", realm).increment();
        }
        log.warn("Synchronous Keycloak user revocation failed for realm '{}': {}",
                safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()));
    }

    <T> T executeWithClient(Function<Keycloak, T> operation) {
        if (reuseSharedClient) {
            return operation.apply(getOrCreateSharedClient());
        }
        try (Keycloak keycloak = clientFactory.apply(effectiveBoundedProperties())) {
            return operation.apply(keycloak);
        }
    }

    private <T> T executeWithRevocationClient(long timeoutMs, Function<Keycloak, T> operation) {
        if (reuseSharedClient) {
            return operation.apply(getOrCreateRevocationClient(timeoutMs));
        }
        try (Keycloak keycloak = clientFactory.apply(effectiveRevocationProperties(timeoutMs))) {
            return operation.apply(keycloak);
        }
    }

    private Keycloak getOrCreateSharedClient() {
        Keycloak current = sharedClient;
        if (current != null && !current.isClosed()) {
            return current;
        }
        synchronized (clientLock) {
            if (sharedClient == null || sharedClient.isClosed()) {
                sharedClient = clientFactory.apply(effectiveBoundedProperties());
            }
            return sharedClient;
        }
    }

    private Keycloak getOrCreateRevocationClient(long timeoutMs) {
        Keycloak current = revocationClient;
        if (current != null && !current.isClosed() && revocationClientTimeoutMs == timeoutMs) {
            return current;
        }
        synchronized (clientLock) {
            if (revocationClient == null || revocationClient.isClosed() || revocationClientTimeoutMs != timeoutMs) {
                if (revocationClient != null) {
                    revocationClient.close();
                }
                revocationClient = clientFactory.apply(effectiveRevocationProperties(timeoutMs));
                revocationClientTimeoutMs = timeoutMs;
            }
            return revocationClient;
        }
    }

    private KeycloakAdminProperties effectiveBoundedProperties() {
        KeycloakAdminProperties bounded = baseAdminPropertiesCopy();
        bounded.setConnectTimeoutMs(clampTimeoutMs(properties.getConnectTimeoutMs()));
        bounded.setReadTimeoutMs(clampTimeoutMs(properties.getReadTimeoutMs()));
        return bounded;
    }

    private KeycloakAdminProperties effectiveRevocationProperties(long syncRevokeTimeoutMs) {
        long boundedTotal = Math.max(500L, Math.min(syncRevokeTimeoutMs, 10 * 1000L));
        int revConnect = Math.max(MIN_HTTP_TIMEOUT_MS,
                (int) Math.min(properties.getConnectTimeoutMs(), boundedTotal / 3L));
        int revRead = Math.max(MIN_HTTP_TIMEOUT_MS,
                (int) Math.min(properties.getReadTimeoutMs(), boundedTotal - revConnect));
        KeycloakAdminProperties bounded = baseAdminPropertiesCopy();
        bounded.setConnectTimeoutMs(revConnect);
        bounded.setReadTimeoutMs(revRead);
        return bounded;
    }

    private KeycloakAdminProperties baseAdminPropertiesCopy() {
        String serverUrl = properties.getServerUrl();
        if ((serverUrl == null || serverUrl.isBlank()) && securityProperties != null) {
            String internal = securityProperties.normalizedKeycloakInternalBaseUrl();
            serverUrl = !internal.isEmpty() ? internal : securityProperties.normalizedKeycloakBaseUrl();
        }
        KeycloakAdminProperties copy = new KeycloakAdminProperties();
        copy.setServerUrl(serverUrl != null && !serverUrl.isBlank() ? serverUrl : "http://localhost:8080");
        copy.setRealm(properties.getRealm());
        copy.setClientId(properties.getClientId());
        copy.setClientSecret(properties.getClientSecret());
        copy.setUsername(properties.getUsername());
        copy.setPassword(properties.getPassword());
        return copy;
    }

    static int clampTimeoutMs(int timeoutMs) {
        return Math.min(Math.max(timeoutMs, MIN_HTTP_TIMEOUT_MS), MAX_HTTP_TIMEOUT_MS);
    }

    static Keycloak buildBoundedClient(KeycloakAdminProperties props) {
        int connectTimeout = clampTimeoutMs(props.getConnectTimeoutMs());
        int readTimeout = clampTimeoutMs(props.getReadTimeoutMs());
        ClientBuilder clientBuilder = ClientBuilder.newBuilder()
                .connectTimeout(connectTimeout, TimeUnit.MILLISECONDS)
                .readTimeout(readTimeout, TimeUnit.MILLISECONDS)
                .register(JacksonProvider.class);
        if (clientBuilder instanceof ResteasyClientBuilder resteasyBuilder) {
            resteasyBuilder.connectionPoolSize(ADMIN_POOL_SIZE)
                    .maxPooledPerRoute(ADMIN_POOL_SIZE)
                    .connectionCheckoutTimeout(connectTimeout, TimeUnit.MILLISECONDS)
                    .setFollowRedirects(false);
        }
        Client httpClient = clientBuilder.build();
        try {
            KeycloakBuilder builder = KeycloakBuilder.builder()
                    .serverUrl(props.getServerUrl())
                    .realm(props.getRealm())
                    .clientId(props.getClientId())
                    .resteasyClient(httpClient);
            if (props.getClientSecret() != null && !props.getClientSecret().isBlank()) {
                builder.grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                        .clientSecret(props.getClientSecret());
            } else {
                builder.grantType(OAuth2Constants.PASSWORD)
                        .username(props.getUsername())
                        .password(props.getPassword());
            }
            return builder.build();
        } catch (RuntimeException ex) {
            httpClient.close();
            throw ex;
        }
    }

    static long parseSyncVersion(Map<String, List<String>> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return 0L;
        }
        List<String> values = attributes.get(ATTR_AWGMENT_SYNC_VERSION);
        if (values == null || values.isEmpty()) {
            return 0L;
        }
        String raw = values.getFirst();
        if (raw == null || raw.isBlank()) {
            return 0L;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ex) {
            return 0L;
        }
    }

    private static String normalizeLocale(String locale) {
        return (locale == null || locale.isBlank()) ? null : locale.trim();
    }

    private static boolean requiresSessionLogout(UserStatus status) {
        return status == UserStatus.DISABLED || status == UserStatus.REJECTED;
    }

    private static Set<String> normalizeRoles(Collection<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return Set.of();
        }
        Set<String> result = new LinkedHashSet<>();
        for (String role : roles) {
            if (role != null && !role.isBlank()) {
                result.add(role.trim());
            }
        }
        return result;
    }

    static <T> List<T> safeList(List<T> list) {
        return list == null ? List.of() : list;
    }

    static void requireRealmName(String realmName) {
        if (realmName == null || realmName.isBlank()) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak realm name must not be blank."
            );
        }
    }
}
