package com.techsophy.tsf.account.keycloak.role.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request payload to create a non-composite client role on a manageable application client ({@code UC-KC-02}).
 */
public record CreateClientRoleRequest(
        @NotBlank(message = "name must not be blank")
        @Size(max = 100, message = "name must not exceed 100 characters")
        @Pattern(
                regexp = "^(?=.*[a-zA-Z0-9])[a-zA-Z0-9._:-]{1,100}$",
                message = "name may only contain letters, digits, '.', '_', ':', or '-', and must include a letter or digit"
        )
        String name,
        @Size(max = 255, message = "description must not exceed 255 characters")
        String description
) {
}
