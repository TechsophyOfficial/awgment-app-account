package com.techsophy.tsf.account.erasure;

/** Lifecycle of a right-to-erasure request. */
public enum UserErasureStatus {
    /** Waiting out the cooling-off period; can still be cancelled. */
    SCHEDULED,
    /** Cancelled during the cooling-off period. */
    CANCELLED,
    /** Personal data cleared in PostgreSQL; the Keycloak user is still to be deleted. */
    ANONYMISED,
    /** Everything done, including the Keycloak user. */
    COMPLETED
}
