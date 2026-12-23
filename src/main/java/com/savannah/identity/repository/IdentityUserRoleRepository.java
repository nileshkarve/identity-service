package com.savannah.identity.repository;
import com.savannah.identity.domain.IdentityUserRole;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface IdentityUserRoleRepository extends JpaRepository<IdentityUserRole,UUID> {
    List<IdentityUserRole> findByIdentityUserId(UUID userId);
    Optional<IdentityUserRole> findByIdentityUserIdAndIdentityRoleId(UUID userId,UUID roleId);
}