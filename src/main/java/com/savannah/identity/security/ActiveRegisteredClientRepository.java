package com.savannah.identity.security;

import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import java.util.Objects;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

public final class ActiveRegisteredClientRepository implements RegisteredClientRepository {
    private final RegisteredClientRepository delegate;
    private final ApplicationOauthClientRepository mappings;
    private final ApplicationRepository applications;
    public ActiveRegisteredClientRepository(RegisteredClientRepository delegate, ApplicationOauthClientRepository mappings, ApplicationRepository applications) {
        this.delegate=delegate; this.mappings=mappings; this.applications=applications;
    }
    @Override public void save(RegisteredClient registeredClient) { delegate.save(registeredClient); }
    @Override public RegisteredClient findById(String id) {
        RegisteredClient client=delegate.findById(id); return active(client)?client:null;
    }
    @Override public RegisteredClient findByClientId(String clientId) {
        RegisteredClient client=delegate.findByClientId(clientId); return active(client)?client:null;
    }
    private boolean active(RegisteredClient client) {
        if (client==null) return false;
        var mapping=mappings.findByClientId(client.getClientId()).orElse(null);
        if (mapping==null || mapping.getStatus()!=EntityStatus.ACTIVE) return false;
        return applications.findById(mapping.getApplicationId()).filter(a->a.getStatus()==EntityStatus.ACTIVE).isPresent();
    }
}
