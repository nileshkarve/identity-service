package com.savannah.identity.service.impl;

import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.service.ChallengeService;
import com.savannah.identity.service.ChallengeTokenService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import com.savannah.identity.entity.ChallengeStatus;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ChallengeServiceImpl implements ChallengeService {
    private final IdentityChallengeRepository repository;
    private final ChallengeTokenService tokens;
    private final Clock clock;
    private final IdentityProperties properties;
    public IdentityChallengeRepository repository() { return repository; }
    public ChallengeTokenService tokens() { return tokens; }
    public Clock clock() { return clock; }
    public String createToken() { return tokens.createToken(); }
    public byte[] hash(String token) { return tokens.hash(token); }
    public Duration ttl(ChallengePurpose purpose) {
        return switch (purpose) {
            case ACCOUNT_ACTIVATION -> properties.activation().tokenTtl();
            case ACCOUNT_LINK -> properties.challenge().accountLinkTtl();
            case EMAIL_CHANGE -> properties.challenge().emailChangeTtl();
            case PASSWORD_RESET -> properties.password().resetTtl();
        };
    }
    @Transactional(readOnly = true)
    public Optional<IdentityChallenge> findByRawToken(String token) {
        return repository.findByTokenHash(tokens.hash(token));
    }
    @Transactional
    public Optional<IdentityChallenge> findByRawTokenForUpdate(String token) {
        return repository.findByTokenHashForUpdate(tokens.hash(token));
    }
    @Transactional(readOnly = true)
    public Optional<IdentityChallenge> findLatest(UUID accountId, ChallengePurpose purpose) {
        return repository.findFirstByApplicationAccountIdAndPurposeOrderByCreatedAtDesc(accountId, purpose);
    }
    @Transactional
    public void revokeActive(UUID userId, UUID accountId, ChallengePurpose purpose, Instant now) {
        repository.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
                userId, accountId, purpose, ChallengeStatus.ACTIVE).forEach(value -> value.revoke(now));
    }
    @Transactional(readOnly = true)
    public boolean withinResendCooldown(UUID userId, UUID accountId, ChallengePurpose purpose,
            Instant now, Duration cooldown) {
        return !repository.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatusAndCreatedAtAfter(
                userId, accountId, purpose, ChallengeStatus.ACTIVE, now.minus(cooldown)).isEmpty();
    }
}
