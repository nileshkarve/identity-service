package com.savannah.identity.repository;
import com.savannah.identity.domain.ApplicationOauthClient;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ApplicationOauthClientRepository extends JpaRepository<ApplicationOauthClient,UUID> {
    Optional<ApplicationOauthClient> findByClientId(String clientId);
    List<ApplicationOauthClient> findByApplicationId(UUID applicationId);
}