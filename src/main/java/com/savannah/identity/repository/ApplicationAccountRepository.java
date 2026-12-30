package com.savannah.identity.repository;
import com.savannah.identity.entity.ApplicationAccount;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ApplicationAccountRepository extends JpaRepository<ApplicationAccount,UUID> {
    java.util.List<ApplicationAccount> findByIdentityUserId(UUID userId);
    Optional<ApplicationAccount> findByIdentityUserIdAndApplicationId(UUID userId,UUID appId);
}
