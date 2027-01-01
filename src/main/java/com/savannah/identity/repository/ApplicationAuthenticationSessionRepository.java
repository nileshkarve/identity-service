package com.savannah.identity.repository;


import com.savannah.identity.entity.ApplicationAuthenticationSession;
import java.util.Optional;
import java.util.UUID;
import java.time.Instant;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApplicationAuthenticationSessionRepository extends JpaRepository<ApplicationAuthenticationSession, UUID> {
    @org.springframework.data.jpa.repository.Modifying
    @Query("update ApplicationAuthenticationSession s set s.revokedAt = :now "
            + "where s.applicationAccountId = :accountId and s.revokedAt is null")
    int revokeForAccount(@Param("accountId") UUID accountId, @Param("now") Instant now);

    @org.springframework.data.jpa.repository.Modifying
    @Query("update ApplicationAuthenticationSession s set s.revokedAt = :now "
            + "where s.revokedAt is null and (:method is null or s.authMethod = :method) "
            + "and s.applicationAccountId in (select a.id from ApplicationAccount a where a.identityUserId = :userId)")
    int revokeForIdentity(@Param("userId") UUID userId, @Param("method") String method, @Param("now") Instant now);

    Optional<ApplicationAuthenticationSession> findByApplicationIdAndSessionReferenceHash(UUID appId, byte[] hash);
    @Query("select s from ApplicationAuthenticationSession s join ApplicationAccount a on a.id = s.applicationAccountId join IdentityUser u on u.id = a.identityUserId join Application app on app.id = a.applicationId join ApplicationAccountAuthMethod m on m.applicationAccountId = a.id where s.sessionReferenceHash = :hash and s.applicationId = :appId and a.applicationId = :appId and a.status = ApplicationAccountStatus.ACTIVE and u.status = EntityStatus.ACTIVE and app.status = EntityStatus.ACTIVE and m.methodType = s.authMethod and m.status = EntityStatus.ACTIVE and s.revokedAt is null and s.expiresAt > :now")
    Optional<ApplicationAuthenticationSession> findActiveContext(@Param("hash") byte[] hash,
            @Param("appId") UUID appId, @Param("now") Instant now);
    @Query("select app.code from ApplicationAuthenticationSession s join ApplicationAccount a on a.id = s.applicationAccountId join IdentityUser u on u.id = a.identityUserId join Application app on app.id = a.applicationId join ApplicationAccountAuthMethod m on m.applicationAccountId = a.id join ApplicationOauthClient c on c.applicationId = app.id where s.id = :sessionId and s.applicationId = :appId and s.applicationAccountId = :accountId and a.applicationId = :appId and a.status = ApplicationAccountStatus.ACTIVE and u.id = :userId and u.status = EntityStatus.ACTIVE and app.status = EntityStatus.ACTIVE and m.methodType = :method and m.status = EntityStatus.ACTIVE and c.clientId = :clientId and c.status = EntityStatus.ACTIVE and s.revokedAt is null and s.expiresAt > :now")
    Optional<String> findActiveTokenApplicationCode(@Param("sessionId") UUID sessionId,
            @Param("accountId") UUID accountId, @Param("userId") UUID userId, @Param("appId") UUID appId,
            @Param("method") String method, @Param("clientId") String clientId, @Param("now") Instant now);
}
