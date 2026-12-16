package com.techsophy.tsf.account.security;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.unit.DataSize;
import org.springframework.validation.annotation.Validated;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Typed security configuration properties bound from {@code awgment.security.*}.
 */
@Validated
@ConfigurationProperties(prefix = "awgment.security")
public class AwgmentSecurityProperties {

    private static final Set<String> BUILTIN_KEYCLOAK_CLIENTS = Set.of(
            "account",
            "account-console",
            "admin-cli",
            "broker",
            "realm-management",
            "security-admin-console"
    );

    private String platformRealm = "platform";
    private String expectedAudience = "awgment-account";
    private String trustedClientId = "awgment-account";
    private String keycloakBaseUrl = "http://localhost:8080";
    private String keycloakInternalBaseUrl = "";
    private boolean devDocsEnabled = false;
    private List<String> serviceAccountClients = List.of("awgment-service-client");
    private List<String> manageableClients = List.of("awgment-app-client");
    /** Clients allowed to mint HUMAN tokens for this API (validated against {@code azp}). */
    private List<String> trustedHumanClients = List.of("awgment-web", "awgment-platform-cli");

    /**
     * Service clients that may act on behalf of a user in delegated ACL checks (RFC 8693 {@code act} claim).
     * Empty by default, which keeps the {@code act} route switched off.
     */
    private List<String> delegationActorClients = List.of();

    /**
     * Service clients whose user tokens come ONLY from RFC 8693 standard token exchange, so {@code azp} itself names
     * the actor and no {@code act} claim is needed (the claim needs a Keycloak preview feature). Each such client must
     * have every login flow switched off in Keycloak (no standard, implicit or direct-grant flow), otherwise a person
     * could log in through it and pass off their own token as a delegated one. Empty by default (route off).
     */
    private List<String> delegationExchangeActorClients = List.of();

    @Min(1)
    private int decoderCacheMaxSize = 500;

    @Min(0)
    private long decoderCacheTtlSeconds = 300L;

    @Min(100)
    private int oidcConnectTimeoutMs = 5000;

    @Min(100)
    private int oidcReadTimeoutMs = 8000;

    @NotNull
    private DataSize maxJsonBodySize = DataSize.ofKilobytes(256);

    public String getPlatformRealm() {
        return platformRealm;
    }

    public void setPlatformRealm(String platformRealm) {
        this.platformRealm = (platformRealm == null || platformRealm.isBlank())
                ? "platform"
                : platformRealm.trim();
    }

    public String getExpectedAudience() {
        return expectedAudience;
    }

    public void setExpectedAudience(String expectedAudience) {
        this.expectedAudience = (expectedAudience == null || expectedAudience.isBlank())
                ? "awgment-account"
                : expectedAudience.trim();
    }

    public String getTrustedClientId() {
        return trustedClientId;
    }

    public void setTrustedClientId(String trustedClientId) {
        this.trustedClientId = (trustedClientId == null || trustedClientId.isBlank())
                ? "awgment-account"
                : trustedClientId.trim();
    }

    public String getKeycloakBaseUrl() {
        return keycloakBaseUrl;
    }

    public void setKeycloakBaseUrl(String keycloakBaseUrl) {
        this.keycloakBaseUrl = (keycloakBaseUrl == null || keycloakBaseUrl.isBlank())
                ? "http://localhost:8080"
                : keycloakBaseUrl.trim();
    }

    public String normalizedKeycloakBaseUrl() {
        return stripTrailingSlashes(keycloakBaseUrl);
    }

    public String getKeycloakInternalBaseUrl() {
        return keycloakInternalBaseUrl;
    }

    public void setKeycloakInternalBaseUrl(String keycloakInternalBaseUrl) {
        this.keycloakInternalBaseUrl = (keycloakInternalBaseUrl == null || keycloakInternalBaseUrl.isBlank())
                ? ""
                : keycloakInternalBaseUrl.trim();
    }

    public String normalizedKeycloakInternalBaseUrl() {
        if (keycloakInternalBaseUrl == null || keycloakInternalBaseUrl.isBlank()) {
            return "";
        }
        return stripTrailingSlashes(keycloakInternalBaseUrl);
    }

    public int getDecoderCacheMaxSize() {
        return decoderCacheMaxSize;
    }

    public void setDecoderCacheMaxSize(int decoderCacheMaxSize) {
        this.decoderCacheMaxSize = decoderCacheMaxSize;
    }

    public long getDecoderCacheTtlSeconds() {
        return decoderCacheTtlSeconds;
    }

    public void setDecoderCacheTtlSeconds(long decoderCacheTtlSeconds) {
        this.decoderCacheTtlSeconds = decoderCacheTtlSeconds;
    }

    public int getOidcConnectTimeoutMs() {
        return oidcConnectTimeoutMs;
    }

    public void setOidcConnectTimeoutMs(int oidcConnectTimeoutMs) {
        this.oidcConnectTimeoutMs = oidcConnectTimeoutMs;
    }

    public int getOidcReadTimeoutMs() {
        return oidcReadTimeoutMs;
    }

    public void setOidcReadTimeoutMs(int oidcReadTimeoutMs) {
        this.oidcReadTimeoutMs = oidcReadTimeoutMs;
    }

    private static String stripTrailingSlashes(String raw) {
        String base = raw;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    public boolean isDevDocsEnabled() {
        return devDocsEnabled;
    }

    public void setDevDocsEnabled(boolean devDocsEnabled) {
        this.devDocsEnabled = devDocsEnabled;
    }

    public List<String> getServiceAccountClients() {
        return serviceAccountClients;
    }

    public void setServiceAccountClients(List<String> serviceAccountClients) {
        if (serviceAccountClients == null || serviceAccountClients.isEmpty()) {
            this.serviceAccountClients = List.of();
            return;
        }
        this.serviceAccountClients = serviceAccountClients.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(client -> !client.isBlank())
                .distinct()
                .toList();
    }

    public List<String> getManageableClients() {
        return manageableClients;
    }

    public void setManageableClients(List<String> manageableClients) {
        if (manageableClients == null || manageableClients.isEmpty()) {
            this.manageableClients = List.of();
            return;
        }
        this.manageableClients = manageableClients.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(client -> !client.isBlank())
                .distinct()
                .toList();
    }

    public List<String> getTrustedHumanClients() {
        return trustedHumanClients;
    }

    public void setTrustedHumanClients(List<String> trustedHumanClients) {
        if (trustedHumanClients == null || trustedHumanClients.isEmpty()) {
            this.trustedHumanClients = List.of();
            return;
        }
        this.trustedHumanClients = trustedHumanClients.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(client -> !client.isBlank())
                .distinct()
                .toList();
    }

    public List<String> getDelegationActorClients() {
        return delegationActorClients;
    }

    public void setDelegationActorClients(List<String> delegationActorClients) {
        if (delegationActorClients == null || delegationActorClients.isEmpty()) {
            this.delegationActorClients = List.of();
            return;
        }
        this.delegationActorClients = delegationActorClients.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(client -> !client.isBlank())
                .distinct()
                .toList();
    }

    public List<String> getDelegationExchangeActorClients() {
        return delegationExchangeActorClients;
    }

    public void setDelegationExchangeActorClients(List<String> clients) {
        if (clients == null || clients.isEmpty()) {
            this.delegationExchangeActorClients = List.of();
            return;
        }
        this.delegationExchangeActorClients = clients.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(client -> !client.isBlank())
                .distinct()
                .toList();
    }

    /** Exchange-only actors that are really allowed: a browser/CLI client for humans can never be one. */
    public Set<String> effectiveDelegationExchangeActorClients() {
        Set<String> actors = new java.util.LinkedHashSet<>(delegationExchangeActorClients);
        if (trustedHumanClients != null) {
            actors.removeAll(trustedHumanClients);
        }
        return Set.copyOf(actors);
    }

    /** Delegation actors that are really allowed: a browser/CLI client for humans can never be an actor. */
    public Set<String> effectiveDelegationActorClients() {
        Set<String> actors = new java.util.LinkedHashSet<>(delegationActorClients);
        if (trustedHumanClients != null) {
            actors.removeAll(trustedHumanClients);
        }
        return Set.copyOf(actors);
    }

    /**
     * All clients whose tokens are accepted ({@code azp}): trusted human front-ends plus verified service accounts.
     */
    public Set<String> allowedAuthorizedParties() {
        Set<String> parties = new java.util.LinkedHashSet<>();
        if (trustedHumanClients != null) {
            parties.addAll(trustedHumanClients);
        }
        if (serviceAccountClients != null) {
            parties.addAll(serviceAccountClients);
        }
        parties.addAll(effectiveDelegationActorClients());
        parties.addAll(effectiveDelegationExchangeActorClients());
        return Set.copyOf(parties);
    }

    public boolean isClientManageable(String clientName) {
        if (clientName == null || clientName.isBlank()) {
            return false;
        }
        String trimmed = clientName.trim();
        if (BUILTIN_KEYCLOAK_CLIENTS.contains(trimmed.toLowerCase(Locale.ROOT))) {
            return false;
        }
        String trusted = trustedClientId != null ? trustedClientId.trim() : "";
        if (!trusted.isEmpty() && trusted.equalsIgnoreCase(trimmed)) {
            return false;
        }
        return manageableClients != null && manageableClients.contains(trimmed);
    }

    public DataSize getMaxJsonBodySize() {
        return maxJsonBodySize;
    }

    public void setMaxJsonBodySize(DataSize maxJsonBodySize) {
        this.maxJsonBodySize = maxJsonBodySize != null ? maxJsonBodySize : DataSize.ofKilobytes(256);
    }

    public long effectiveMaxJsonBodyBytes() {
        DataSize size = this.maxJsonBodySize != null ? this.maxJsonBodySize : DataSize.ofKilobytes(256);
        return Math.max(1024L, size.toBytes());
    }
}
