package com.savannah.identity.config;

import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.service.SecurityAuditService;
import java.util.Objects;
import java.util.UUID;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

final class AuditedAuthorizationService implements OAuth2AuthorizationService {
    private final OAuth2AuthorizationService delegate;
    private final SecurityAuditService audit;
    private final TransactionTemplate transaction;

    AuditedAuthorizationService(OAuth2AuthorizationService delegate, SecurityAuditService audit,
            PlatformTransactionManager transactions) {
        this.delegate = delegate;
        this.audit = audit;
        this.transaction = new TransactionTemplate(transactions);
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        transaction.executeWithoutResult(status -> persist(authorization));
    }

    private void persist(OAuth2Authorization authorization) {
        var previous = delegate.findById(authorization.getId());
        delegate.save(authorization);
        var current = authorization.getAccessToken();
        if (current == null || !current.isActive() || current.getClaims() == null) return;
        if (previous != null && sameToken(previous.getAccessToken(), current)) return;
        var claims = current.getClaims();
        if (!claims.containsKey(IdentityConstants.CLAIM_ACCOUNT_ID)) return;
        UUID userId = UUID.fromString(Objects.toString(claims.get("sub")));
        UUID accountId = UUID.fromString(Objects.toString(claims.get(IdentityConstants.CLAIM_ACCOUNT_ID)));
        UUID appId = UUID.fromString(Objects.toString(claims.get("application_id")));
        audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.SUCCESS, userId, accountId, appId,
                "oauth-access-token-issued");
    }

    private boolean sameToken(OAuth2Authorization.Token<OAuth2AccessToken> previous,
            OAuth2Authorization.Token<OAuth2AccessToken> current) {
        return previous != null && previous.getToken().getTokenValue().equals(current.getToken().getTokenValue());
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        return delegate.findByToken(token, tokenType);
    }
}
