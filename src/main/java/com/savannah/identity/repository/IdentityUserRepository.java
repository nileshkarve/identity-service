package com.savannah.identity.repository;
import com.savannah.identity.entity.IdentityUser;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
public interface IdentityUserRepository extends JpaRepository<IdentityUser,UUID> {
    Optional<IdentityUser> findByEmail(String email);
    @Query("select u.preferredLanguage from IdentityUser u where u.id = :id")
    Optional<String> findPreferredLanguageById(@Param("id") UUID id);
    @Query("select u.preferredLanguage from IdentityUser u where u.email = :email")
    Optional<String> findPreferredLanguageByEmail(@Param("email") String email);
}
