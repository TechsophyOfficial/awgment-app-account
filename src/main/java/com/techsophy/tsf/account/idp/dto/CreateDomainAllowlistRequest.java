package com.techsophy.tsf.account.idp.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Request payload for creating a trusted-IdP domain allowlist policy (UC-AUTH-08).
 */
public record CreateDomainAllowlistRequest(
        @NotBlank(message = "domainName must not be blank")
        @Size(max = 253, message = "domainName must not exceed 253 characters")
        String domainName,
        @NotBlank(message = "idpAlias must not be blank")
        @Size(max = 100, message = "idpAlias must not exceed 100 characters")
        String idpAlias,
        Boolean autoApprove,
        @Size(max = 100, message = "defaultRoles must not exceed 100 items")
        List<String> defaultRoles
) {

    public CreateDomainAllowlistRequest {
        autoApprove = autoApprove != null ? autoApprove : Boolean.FALSE;
        defaultRoles = defaultRoles == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(defaultRoles));
    }
}
