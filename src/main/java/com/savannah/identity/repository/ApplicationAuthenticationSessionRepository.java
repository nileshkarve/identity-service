package com.savannah.identity.repository;

import com.savannah.identity.entity.ApplicationAuthenticationSession;
import java.util.Optional;
import java.util.UUID;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApplicationAuthenticationSessionRepository extends JpaRepository<ApplicationAuthenticationSession, UUID> {
    Optional<ApplicationAuthenticationSession> findByApplicationIdAndSessionReferenceHash(UUID appId, byte[] hash);
    @Query("select s from ApplicationAuthenticationSession s join ApplicationAccount a on a.id = s.applicationAccountId join IdentityUser u on u.id = a.identityUserId join Application app on app.id = a.applicationId join ApplicationAccountAuthMethod m on m.applicationAccountId = a.id where s.sessionReferenceHash = :hash and s.applicationId = :appId and a.applicationId = :appId and a.status = com.savannah.identity.entity.ApplicationAccountStatus.ACTIVE and u.status = com.savannah.identity.entity.EntityStatus.ACTIVE and app.status = com.savannah.identity.entity.EntityStatus.ACTIVE and m.methodType = s.authMethod and m.status = com.savannah.identity.entity.EntityStatus.ACTIVE and s.revokedAt is null and s.expiresAt > :now")
    Optional<ApplicationAuthenticationSession> findActiveContext(@Param("hash") byte[] hash,
            @Param("appId") UUID appId, @Param("now") Instant now);
    @Query("select app.code from ApplicationAuthenticationSession s join ApplicationAccount a on a.id = s.applicationAccountId join IdentityUser u on u.id = a.identityUserId join Application app on app.id = a.applicationId join ApplicationAccountAuthMethod m on m.applicationAccountId = a.id join ApplicationOauthClient c on c.applicationId = app.id where s.id = :sessionId and s.applicationId = :appId and s.applicationAccountId = :accountId and a.applicationId = :appId and a.status = com.savannah.identity.entity.ApplicationAccountStatus.ACTIVE and u.id = :userId and u.status = com.savannah.identity.entity.EntityStatus.ACTIVE and app.status = com.savannah.identity.entity.EntityStatus.ACTIVE and m.methodType = :method and m.status = com.savannah.identity.entity.EntityStatus.ACTIVE and c.clientId = :clientId and c.status = com.savannah.identity.entity.EntityStatus.ACTIVE and s.revokedAt is null and s.expiresAt > :now")
    Optional<String> findActiveTokenApplicationCode(@Param("sessionId") UUID sessionId,
            @Param("accountId") UUID accountId, @Param("userId") UUID userId, @Param("appId") UUID appId,
            @Param("method") String method, @Param("clientId") String clientId, @Param("now") Instant now);
}
