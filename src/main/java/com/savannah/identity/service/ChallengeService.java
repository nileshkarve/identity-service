package com.savannah.identity.service;

import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.repository.IdentityChallengeRepository;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.time.Instant;
import java.util.UUID;

public interface ChallengeService {
    IdentityChallengeRepository repository();
    ChallengeTokenService tokens();
    Clock clock();
    String createToken();
    byte[] hash(String token);
    Duration ttl(ChallengePurpose purpose);
    Optional<IdentityChallenge> findByRawToken(String token);
    Optional<IdentityChallenge> findByRawTokenForUpdate(String token);
    Optional<IdentityChallenge> findLatest(UUID accountId, ChallengePurpose purpose);
    void revokeActive(UUID userId, UUID accountId, ChallengePurpose purpose, Instant now);
    boolean withinResendCooldown(UUID userId, UUID accountId, ChallengePurpose purpose,
            Instant now, Duration cooldown);
}
