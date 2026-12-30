package com.savannah.identity.security;

import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

public final class ActiveRegisteredClientRepository implements RegisteredClientRepository {
    private final RegisteredClientRepository delegate;
    private final ApplicationOauthClientRepository mappings;
    public ActiveRegisteredClientRepository(RegisteredClientRepository delegate, ApplicationOauthClientRepository mappings) {
        this.delegate=delegate;
         this.mappings=mappings;
    }
    @Override public void save(RegisteredClient registeredClient) { delegate.save(registeredClient);
    }
    @Override public RegisteredClient findById(String id) {
        RegisteredClient client=delegate.findById(id);
        return active(client)?client:null;
    }
    @Override public RegisteredClient findByClientId(String clientId) {
        RegisteredClient client=delegate.findByClientId(clientId);
        return active(client)?client:null;
    }
    private boolean active(RegisteredClient client) {
        if (client==null) return false;
        return mappings.existsActiveClientAndApplication(client.getClientId());
    }
}
