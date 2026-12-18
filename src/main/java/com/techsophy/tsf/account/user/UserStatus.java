package com.techsophy.tsf.account.user;

/**
 * Lifecycle status of a tenant user stored in {@code tp_user}.
 */
public enum UserStatus {
    PENDING_APPROVAL,
    ACTIVE,
    REJECTED,
    DISABLED,
    /** Personal data erased (DPDPA / GDPR). The row is kept, anonymised, so ids stay valid. */
    ERASED
}
