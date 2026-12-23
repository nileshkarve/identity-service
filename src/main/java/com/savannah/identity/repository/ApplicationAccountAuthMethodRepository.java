package com.savannah.identity.repository;
import com.savannah.identity.domain.ApplicationAccountAuthMethod;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ApplicationAccountAuthMethodRepository extends JpaRepository<ApplicationAccountAuthMethod,UUID> {
    Optional<ApplicationAccountAuthMethod> findByApplicationAccountIdAndMethodType(UUID accountId,String methodType);
}