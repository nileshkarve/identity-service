package com.savannah.identity.repository;
import com.savannah.identity.entity.EntityStatus;

import com.savannah.identity.entity.ApplicationOauthClient;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
public interface ApplicationOauthClientRepository extends JpaRepository<ApplicationOauthClient,UUID> {
    Optional<ApplicationOauthClient> findByClientId(String clientId);
    Page<ApplicationOauthClient> findByApplicationId(UUID applicationId, Pageable pageable);
    @Query("select (count(c) > 0) from ApplicationOauthClient c join Application a on a.id = c.applicationId where c.clientId = :clientId and c.status = EntityStatus.ACTIVE and a.status = EntityStatus.ACTIVE")
    boolean existsActiveClientAndApplication(@Param("clientId") String clientId);
}
