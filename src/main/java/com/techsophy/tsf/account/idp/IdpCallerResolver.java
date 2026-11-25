package com.techsophy.tsf.account.idp;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shared validation and {@link CallerPrincipal} resolution helpers for Phase 3 IdP and allowlist APIs.
 */
final class IdpCallerResolver {

    static final int MAX_PAGE_SIZE = 100;
    private static final Pattern IDP_ALIAS_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9._-]{1,99}$");

    private IdpCallerResolver() {
    }

    static String validateIdpAlias(String rawAlias) {
        if (rawAlias == null || rawAlias.isBlank() || !IDP_ALIAS_PATTERN.matcher(rawAlias).matches()) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "idpAlias must be 2 to 100 lowercase alphanumeric, dot, underscore, or hyphen characters."
            );
        }
        return rawAlias;
    }

    static void validatePagination(int page, int size) {
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }
    }

    static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
                return true;
            }
        }
        return false;
    }

    static CallerPrincipal resolveCaller(
            Jwt jwt,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            String realmIssuerPrefix) {
        String subject = resolveSubject(jwt);
        String tenantRealm = resolveTenantRealm(jwt, realmIssuerPrefix);
        Set<String> roles = resolveDirectRoles();
        boolean verifiedService = serviceAccountDetector.isVerifiedServiceAccount(jwt);
        return new CallerPrincipal(subject, tenantRealm, roles, verifiedService);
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

    private static String resolveTenantRealm(Jwt jwt, String realmIssuerPrefix) {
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
