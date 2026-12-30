package com.savannah.identity.service;
import java.util.UUID;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.ChallengeStatus;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.ExternalIdentity;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ExternalIdentityRepository;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.security.GoogleRedirectError;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

public interface GoogleOidcRegistrationService {
    public void validateClaims(String issuer, String subject, List<String> audiences, Object emailVerified, Instant expiresAt, String expectedAudience, Instant now);
    public ApplicationAccount register(String clientId, String issuer, String subject, String email, String displayName, boolean emailVerified);
    public ApplicationAccount register(String applicationCode, String clientId, String issuer, String subject, String email, String displayName, boolean emailVerified);
}
