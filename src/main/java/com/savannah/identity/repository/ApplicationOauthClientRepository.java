package com.savannah.identity.repository;
import com.savannah.identity.entity.ApplicationOauthClient;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
public interface ApplicationOauthClientRepository extends JpaRepository<ApplicationOauthClient,UUID> {
    Optional<ApplicationOauthClient> findByClientId(String clientId);
    List<ApplicationOauthClient> findByApplicationId(UUID applicationId);
    @Query("select (count(c) > 0) from ApplicationOauthClient c join Application a on a.id = c.applicationId where c.clientId = :clientId and c.status = com.savannah.identity.entity.EntityStatus.ACTIVE and a.status = com.savannah.identity.entity.EntityStatus.ACTIVE")
    boolean existsActiveClientAndApplication(@Param("clientId") String clientId);
}
