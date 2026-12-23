package com.savannah.identity.repository;
import com.savannah.identity.domain.IdentityRole;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface IdentityRoleRepository extends JpaRepository<IdentityRole,UUID> {
    Optional<IdentityRole> findByRoleCode(String roleCode);
}