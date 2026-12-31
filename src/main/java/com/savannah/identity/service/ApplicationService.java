package com.savannah.identity.service;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import com.savannah.identity.entity.*;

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
