package com.techsophy.tsf.account.user;

import java.util.Set;

/**
 * Immutable representation of the authenticated caller resolved from Spring Security context.
 *
 * @param delegatedActorClientId the verified service client acting for {@code subject} (RFC 8693 {@code act}), or null
 */
public record CallerPrincipal(
        String subject,
        String tenantRealm,
        Set<String> directRoles,
        boolean verifiedServiceAccount,
        String delegatedActorClientId
) {

    public CallerPrincipal {
        directRoles = directRoles == null ? Set.of() : Set.copyOf(directRoles);
    }

    public CallerPrincipal(String subject, String tenantRealm, Set<String> directRoles, boolean verifiedServiceAccount) {
        this(subject, tenantRealm, directRoles, verifiedServiceAccount, null);
    }
}
