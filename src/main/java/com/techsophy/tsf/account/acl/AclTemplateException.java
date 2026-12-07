package com.techsophy.tsf.account.acl;

/** Raised when an ACL template cannot be compiled or rendered safely; evaluation treats it as fail-closed. */
public class AclTemplateException extends RuntimeException {

    public AclTemplateException(String message) {
        super(message);
    }

    public AclTemplateException(String message, Throwable cause) {
        super(message, cause);
    }
}
