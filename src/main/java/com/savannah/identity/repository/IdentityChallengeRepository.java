package com.savannah.identity.repository;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.ChallengeStatus;
import com.savannah.identity.entity.IdentityChallenge;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import jakarta.persistence.LockModeType;
public interface IdentityChallengeRepository extends JpaRepository<IdentityChallenge,UUID> {
    Optional<IdentityChallenge> findByTokenHash(byte[] tokenHash);
    Optional<IdentityChallenge> findFirstByApplicationAccountIdAndPurposeOrderByCreatedAtDesc(UUID accountId, ChallengePurpose purpose);
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select challenge from IdentityChallenge challenge where challenge.tokenHash = :tokenHash")
    Optional<IdentityChallenge> findByTokenHashForUpdate(@Param("tokenHash") byte[] tokenHash);
    List<IdentityChallenge> findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
        UUID userId,UUID accountId,ChallengePurpose purpose,ChallengeStatus status);
    List<IdentityChallenge> findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatusAndCreatedAtAfter(
        UUID userId,UUID accountId,ChallengePurpose purpose,ChallengeStatus status,Instant createdAt);
}
