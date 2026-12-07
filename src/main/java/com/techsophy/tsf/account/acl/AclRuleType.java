package com.techsophy.tsf.account.acl;

/** Principal matcher kinds supported by an ACL rule ({@code UC-ACL-01}). */
public enum AclRuleType {
    /** Matches the evaluated principal's username (admin/IdP-managed {@code tp_user.user_name}). */
    USERS,
    /** Matches membership of an active tp_group, by Awgment group id or Keycloak group id. */
    GROUPS,
    /** Matches any effective client role of the evaluated principal. */
    ROLES,
    /** Matches only verified service accounts holding {@code awgment-system-service}. */
    SYSTEM,
    /** Matches every evaluated principal. */
    ALL
}
