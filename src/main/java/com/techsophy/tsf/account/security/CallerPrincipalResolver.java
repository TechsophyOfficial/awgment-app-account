package com.techsophy.tsf.account.security;

import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Shared security context and JWT principal extraction component used across v2 controllers.
 */
@Component
public class CallerPrincipalResolver {

    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final DelegatedActorDetector delegatedActorDetector;
    private final String realmIssuerPrefix;

    public CallerPrincipalResolver(
            ServiceAccountPrincipalDetector serviceAccountDetector,
            DelegatedActorDetector delegatedActorDetector,
            AwgmentSecurityProperties securityProperties) {
        this.serviceAccountDetector = serviceAccountDetector;
        this.delegatedActorDetector = delegatedActorDetector;
        this.realmIssuerPrefix = securityProperties.normalizedKeycloakBaseUrl() + "/realms/";
    }

    public CallerPrincipal resolveCaller(Jwt jwt) {
        String subject = resolveSubject(jwt);
        String tenantRealm = resolveTenantRealm(jwt);
        Set<String> roles = resolveDirectRoles();
        boolean verifiedService = serviceAccountDetector.isVerifiedServiceAccount(jwt);
        String actor = verifiedService ? null : delegatedActorDetector.verifiedActorClientId(jwt).orElse(null);
        return new CallerPrincipal(subject, tenantRealm, roles, verifiedService, actor);
    }

    public String resolveTenantRealm(Jwt jwt) {
        String contextTenant = TenantContext.getTenantId();
        if (contextTenant != null && !TenantContext.DEFAULT_TENANT.equals(contextTenant)) {
            return contextTenant;
        }
        if (jwt != null) {
            String issuer = jwt.getIssuer() != null
                    ? jwt.getIssuer().toString()
                    : jwt.getClaimAsString(JwtClaimNames.ISS);
            if (issuer != null && issuer.startsWith(realmIssuerPrefix)) {
                String realm = issuer.substring(realmIssuerPrefix.length());
                if (TenantIdValidator.isValid(realm)) {
                    return realm;
                }
            }
        }
        return TenantContext.DEFAULT_TENANT;
    }

    private static String resolveSubject(Jwt jwt) {
        if (jwt != null && jwt.getSubject() != null && !jwt.getSubject().isBlank()) {
            return jwt.getSubject().trim();
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getName() != null && !auth.getName().isBlank()) {
            return auth.getName().trim();
        }
        return null;
    }

    private static Set<String> resolveDirectRoles() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || auth.getAuthorities() == null) {
            return Set.of();
        }
        Set<String> roles = new LinkedHashSet<>();
        for (GrantedAuthority authority : auth.getAuthorities()) {
            if (authority != null && authority.getAuthority() != null && !authority.getAuthority().isBlank()) {
                roles.add(authority.getAuthority());
            }
        }
        return Set.copyOf(roles);
    }
}
