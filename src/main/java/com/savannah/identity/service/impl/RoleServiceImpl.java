package com.savannah.identity.service.impl;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.service.*;
import com.savannah.identity.entity.IdentityRole;
import com.savannah.identity.entity.IdentityUserRole;
import com.savannah.identity.entity.IdentityServiceRole;
import com.savannah.identity.repository.IdentityRoleRepository;
import com.savannah.identity.repository.IdentityUserRoleRepository;
import java.util.UUID;
import java.util.Arrays;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
@RequiredArgsConstructor
public class RoleServiceImpl implements RoleService {
    private final IdentityRoleRepository roles;
    private final IdentityUserRoleRepository userRoles;
    
    @Transactional public void seedFixedRoles() {
        Arrays.stream(IdentityServiceRole.values()).forEach(role -> roles.findByRoleCode(role.name())
            .orElseGet(() -> roles.save(new IdentityRole(role))));
    }
    @Transactional(readOnly=true) public List<String> listRoles() {
        return roles.findAll().stream().map(IdentityRole::getRoleCode).sorted().toList();
    }
    @Transactional
    public void assignRoleInternal(UUID userId, IdentityServiceRole role) {
        IdentityRole identityRole=roles.findByRoleCode(role.name()).orElseThrow();
        if(userRoles.findByIdentityUserIdAndIdentityRoleId(userId,identityRole.getId()).isEmpty())
            userRoles.save(new IdentityUserRole(userId,identityRole.getId()));
    }
    @Transactional
    public void revokeRoleInternal(UUID userId, IdentityServiceRole role) {
        IdentityRole identityRole=roles.findByRoleCode(role.name()).orElseThrow();
        IdentityUserRole mapping=userRoles.findByIdentityUserIdAndIdentityRoleId(userId,identityRole.getId())
            .orElseThrow(()->new IllegalArgumentException("Role assignment not found"));
        userRoles.delete(mapping);
    }
}
