package com.savannah.identity.service;
import com.savannah.identity.entity.IdentityRole;
import com.savannah.identity.entity.IdentityServiceRole;
import com.savannah.identity.repository.IdentityRoleRepository;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface RoleService {
    void assignRoleInternal(UUID userId, IdentityServiceRole role);
    void revokeRoleInternal(UUID userId, IdentityServiceRole role);
    public void seedFixedRoles();
    public List<String> listRoles();

}
