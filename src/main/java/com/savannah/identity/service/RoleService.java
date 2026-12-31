package com.savannah.identity.service;
import com.savannah.identity.entity.IdentityServiceRole;
import java.util.List;
import java.util.UUID;

public interface RoleService {
    void assignRoleInternal(UUID userId, IdentityServiceRole role);
    void revokeRoleInternal(UUID userId, IdentityServiceRole role);
    public void seedFixedRoles();
    public List<String> listRoles();

}
