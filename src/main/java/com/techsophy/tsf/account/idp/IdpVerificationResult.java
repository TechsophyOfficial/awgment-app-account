package com.techsophy.tsf.account.idp;

/**
 * Immutable evaluation result determining whether a JWT represents a verified enterprise external IdP login.
 */
public record IdpVerificationResult(
        String idpAlias,
        boolean emailVerified,
        boolean trustedIdpConfigured,
        boolean trustedIdpEnabled,
        boolean externalTenantMatched,
        boolean verifiedExternalIdp,
        String failureReason
) {
}
