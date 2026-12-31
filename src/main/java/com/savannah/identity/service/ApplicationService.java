package com.savannah.identity.service;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.LinkedHashSet;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import java.util.List;
import java.util.Locale;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import java.time.Duration;
import java.util.UUID;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;

public interface ApplicationService {
    public void seedConsole();
    public void seedConsoleClient();
    public Page<Application> list(Pageable pageable);
    public Application create(String code, String name, String loginUrl, String activationUrl, String passwordResetUrl);
    public Application update(String code, String name, EntityStatus status, Boolean googleOidcEnabled, String loginUrl, String activationUrl, String passwordResetUrl);
    public ClientRegistration createClientRegistration(String code, String clientId, String clientType, String scopes, String redirectUris);
    public Page<ApplicationOauthClient> listClients(String code, Pageable pageable);
    public ApplicationOauthClient updateClient(String code, String clientId, String clientType, String scopes, String redirectUris, EntityStatus status);
    public record ClientRegistration(ApplicationOauthClient client, String clientSecret) {
    }
}
