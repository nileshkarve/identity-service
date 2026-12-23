package com.savannah.identity.repository;
import com.savannah.identity.domain.IdentityUser;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface IdentityUserRepository extends JpaRepository<IdentityUser,UUID> {
    Optional<IdentityUser> findByEmailIgnoreCase(String email);
}