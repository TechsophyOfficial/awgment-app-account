package com.techsophy.tsf.account.acl.dto;

import com.techsophy.tsf.account.acl.AclContextType;
import com.techsophy.tsf.account.acl.AclRule;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.Map;

/** Full-replacement update payload for an ACL guarded by optimistic locking ({@code UC-ACL-02}). */
public record UpdateAclRequest(
        @NotBlank(message = "name must not be blank")
        @Size(max = 100, message = "name must not exceed 100 characters")
        @Pattern(regexp = "^[^\\p{Cntrl}]+$", message = "name must not contain control characters")
        String name,
        @Size(max = 500, message = "description must not exceed 500 characters")
        String description,
        Map<String, AclContextType> allowedContextKeys,
        @NotNull(message = "read must not be null") @Valid List<AclRule> read,
        @NotNull(message = "update must not be null") @Valid List<AclRule> update,
        @NotNull(message = "delete must not be null") @Valid List<AclRule> delete,
        @NotNull(message = "version is required") @Min(value = 0, message = "version must be >= 0")
        Long version
) {
}
