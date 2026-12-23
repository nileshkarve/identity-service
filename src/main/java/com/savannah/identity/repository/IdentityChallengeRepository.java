package com.savannah.identity.repository;
import com.savannah.identity.domain.ChallengePurpose;
import com.savannah.identity.domain.ChallengeStatus;
import com.savannah.identity.domain.IdentityChallenge;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface IdentityChallengeRepository extends JpaRepository<IdentityChallenge,UUID> {
    Optional<IdentityChallenge> findByTokenHash(byte[] tokenHash);
    List<IdentityChallenge> findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
        UUID userId,UUID accountId,ChallengePurpose purpose,ChallengeStatus status);
    List<IdentityChallenge> findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatusAndCreatedAtAfter(
        UUID userId,UUID accountId,ChallengePurpose purpose,ChallengeStatus status,Instant createdAt);
}