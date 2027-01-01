package com.savannah.identity.security;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import java.util.Arrays;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.IdentityUserRepository;
import java.util.UUID;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class AuthenticatedIdentityResolver {
    private final IdentityUserRepository users;
    private final IdentityProperties properties;
    private final ApplicationOauthClientRepository clients;
    private final ApplicationRepository applications;

    

    /**
     * Resolves the global identity represented by a Spring Security authentication.
     * Identity UUIDs are taken from the database-backed principal or validated JWT subject.
     *
     * @param authentication authenticated request context
     * @return stable identity identifier and email address
     * @throws AccessDeniedException when the principal cannot be tied to an identity
     */
    public Identity resolve(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new AccessDeniedException("Authenticated identity required");
        }
        Object principal = authentication.getPrincipal();
        if (principal instanceof IdentityUserDetails details) {
            return new Identity(details.userId(), details.email());
        }
        if (principal instanceof Jwt jwt) {
            UUID userId = parseUserId(jwt.getSubject());
            String email = jwt.getClaimAsString("email");
            if (email == null || email.isBlank()) {
                email = users.findById(userId).map(IdentityUser::getEmail)
                        .orElseThrow(() -> new AccessDeniedException("Authenticated identity was not found"));
            }
            return new Identity(userId, email);
        }
        return resolveByName(authentication.getName());
    }

    private Identity resolveByName(String name) {
        return users.findByEmail(name)
                .map(user -> new Identity(user.getId(), user.getEmail()))
                .orElseThrow(() -> new AccessDeniedException("Authenticated identity was not found"));
    }

    public static UUID userId(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) return null;
        Object principal = authentication.getPrincipal();
        if (principal instanceof IdentityUserDetails details) return details.userId();
        if (principal instanceof Jwt jwt) return parseUserIdOrNull(jwt.getSubject());
        return null;
    }

    /**
     * Resolves the OAuth client identifier for authenticated client-credentials requests.
     * Requires a scoped machine access token bound to an active application.
     *
     * @param authentication authenticated OAuth client context
     * @return the client identifier used to scope internal operations
     * @throws AccessDeniedException when no authenticated client is available
     */
    public String authenticatedClientId(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new AccessDeniedException("Authenticated client required");
        }
        if (authentication.getPrincipal() instanceof Jwt jwt
                && "client_credentials".equals(jwt.getClaimAsString("grant_type"))
                && "registration".equals(jwt.getClaimAsString("purpose"))
                && properties.oauth2().issuer().equals(jwt.getClaimAsString("iss"))
                && java.util.List.of("identity-registration").equals(jwt.getAudience())) {
            String clientId = jwt.getClaimAsString(IdentityConstants.CLAIM_CLIENT_ID);
            if (clientId != null && clientId.equals(jwt.getSubject()) && permitsRegistration(clientId, jwt)) {
                return clientId;
            }
        }
        throw new AccessDeniedException("Registration client required");
    }

    private boolean permitsRegistration(String clientId, Jwt jwt) {
        var mapping = clients.findByClientId(clientId)
                .filter(client -> IdentityConstants.CLIENT_TYPE_CONFIDENTIAL_BFF.equals(client.getClientType()))
                .orElseThrow(() -> new AccessDeniedException("Confidential client required"));
        var app = applications.findById(mapping.getApplicationId()).orElseThrow(() -> new AccessDeniedException("Application required"));
        String scope = app.getCode().toLowerCase(Locale.ROOT) + ":accounts.register";
        return clients.existsActiveClientAndApplication(clientId)
                && mapping.getAllowedScopes() != null
                && Arrays.asList(mapping.getAllowedScopes().split("\\s+")).contains(scope)
                && java.util.List.of(scope).equals(jwt.getClaimAsStringList("scope"));
    }

    private static UUID parseUserId(String subject) {
        try {
            return UUID.fromString(subject);
        } catch (RuntimeException failure) {
            throw new AccessDeniedException("Authenticated JWT subject is not a valid identity identifier");
        }
    }

    private static UUID parseUserIdOrNull(String subject) {
        try {
            return UUID.fromString(subject);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    public record Identity(UUID userId, String email) {}
}
