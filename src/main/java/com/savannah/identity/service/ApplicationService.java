package com.savannah.identity.service;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class ApplicationService {
    private final ApplicationRepository applications; private final ApplicationOauthClientRepository clients;
    public ApplicationService(ApplicationRepository applications,ApplicationOauthClientRepository clients) { this.applications=applications; this.clients=clients; }
    @Transactional public void seedConsole() { applications.findByCode("IDENTITY_CONSOLE").orElseGet(()->applications.save(new Application("IDENTITY_CONSOLE","Identity Service Console"))); }
    @Transactional(readOnly=true) public List<Application> list() { return applications.findAll(); }
    @Transactional public Application create(String code,String name) {
        String normalized=code==null?"":code.trim().toUpperCase(Locale.ROOT);
        if(!normalized.matches("[A-Z][A-Z0-9_]{1,63}") || name==null || name.isBlank()) throw new IllegalArgumentException("Application code and name are required");
        if(applications.findByCode(normalized).isPresent()) throw new IllegalStateException("An application with this code already exists");
        return applications.save(new Application(normalized,name.trim()));
    }
    @Transactional public Application update(String code,String name,EntityStatus status) {
        Application app=applications.findByCode(code).orElseThrow(()->new IllegalArgumentException("Application not found"));
        if(name==null || name.isBlank()) throw new IllegalArgumentException("Application name is required");
        app.update(name.trim(),status==null?app.getStatus():status); return app;
    }
    @Transactional public Application update(String code,String name,EntityStatus status,Boolean googleOidcEnabled) {
        Application application=update(code,name,status);
        if(googleOidcEnabled!=null) application.setGoogleOidcEnabled(googleOidcEnabled);
        return application;
    }
    @Transactional public ApplicationOauthClient createClient(String code,String clientId,String clientType,String scopes) {
        Application app=applications.findByCode(code).orElseThrow(()->new IllegalArgumentException("Application not found"));
        if(clientId==null || clientId.isBlank() || clientType==null || clientType.isBlank()) throw new IllegalArgumentException("Client identifier and type are required");
        if(clients.findByClientId(clientId).isPresent()) throw new IllegalStateException("OAuth client is already mapped");
        return clients.save(new ApplicationOauthClient(app.getId(),clientId,clientType,scopes));
    }
    @Transactional(readOnly=true) public List<ApplicationOauthClient> listClients(String code) {
        Application app=applications.findByCode(code).orElseThrow(()->new IllegalArgumentException("Application not found"));
        return clients.findByApplicationId(app.getId());
    }
    @Transactional public ApplicationOauthClient updateClient(String code,String clientId,String clientType,String scopes,EntityStatus status) {
        Application app=applications.findByCode(code).orElseThrow(()->new IllegalArgumentException("Application not found"));
        ApplicationOauthClient client=clients.findByClientId(clientId).filter(value->value.getApplicationId().equals(app.getId()))
            .orElseThrow(()->new IllegalArgumentException("OAuth client mapping not found"));
        if(clientType==null || clientType.isBlank()) throw new IllegalArgumentException("Client type is required");
        client.update(clientType,scopes,status==null?client.getStatus():status); return client;
    }
}
