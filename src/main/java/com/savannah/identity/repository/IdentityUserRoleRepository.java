package com.savannah.identity.repository;
import com.savannah.identity.entity.IdentityUserRole;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
public interface IdentityUserRoleRepository extends JpaRepository<IdentityUserRole,UUID> {
    List<IdentityUserRole> findByIdentityUserId(UUID userId);
    Optional<IdentityUserRole> findByIdentityUserIdAndIdentityRoleId(UUID userId,UUID roleId);
    @Query("select r.roleCode from IdentityUserRole ur join IdentityRole r on r.id = ur.identityRoleId where ur.identityUserId = :userId")
    List<String> findRoleCodesByIdentityUserId(@Param("userId") UUID userId);
}
