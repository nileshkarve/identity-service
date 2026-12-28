package com.savannah.identity.service;
import com.savannah.identity.entity.IdentityRole;
import com.savannah.identity.entity.IdentityServiceRole;
import com.savannah.identity.repository.IdentityRoleRepository;
import java.util.Arrays;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class RoleService {
    private final IdentityRoleRepository roles;
    public RoleService(IdentityRoleRepository roles) { this.roles=roles;
    }
    @Transactional public void seedFixedRoles() {
        Arrays.stream(IdentityServiceRole.values()).forEach(role -> roles.findByRoleCode(role.name())
            .orElseGet(() -> roles.save(new IdentityRole(role))));
    }
    @Transactional(readOnly=true) public List<String> listRoles() {
        return roles.findAll().stream().map(IdentityRole::getRoleCode).sorted().toList();
    }
}
