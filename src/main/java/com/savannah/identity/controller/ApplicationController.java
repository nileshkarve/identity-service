package com.savannah.identity.controller;
import com.savannah.identity.dto.*;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.service.ApplicationService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;
@RestController @RequestMapping("/api/v1/applications")
public class ApplicationController {
    private final ApplicationService applications;
    private final ApiResponseFactory responses;
    public ApplicationController(ApplicationService applications,ApiResponseFactory responses) { this.applications=applications;
     this.responses=responses;
    }
    @GetMapping public ApiResponse<java.util.List<ApplicationView>> list() { return responses.create("success.application.listed",applications.list().stream().map(this::view).toList());
    }
    @PostMapping public ApiResponse<ApplicationView> create(@Valid @RequestBody CreateApplicationRequest request) { return responses.create("success.application.created",view(applications.create(request.code(),request.name())));
    }
    @PatchMapping("/{code}") public ApiResponse<ApplicationView> update(@PathVariable String code,@Valid @RequestBody UpdateApplicationRequest request) {
        return responses.create("success.application.updated",view(applications.update(code,request.name(),request.status(),request.googleOidcEnabled())));
    }
    @GetMapping("/{code}/oauth-clients") public ApiResponse<java.util.List<ClientView>> clients(@PathVariable String code) {
        return responses.create("success.application.listed",applications.listClients(code).stream().map(this::clientView).toList());
    }
    @PostMapping("/{code}/oauth-clients") public ApiResponse<ClientView> createClient(@PathVariable String code,@Valid @RequestBody CreateClientRequest request) {
        var registration=applications.createClientRegistration(code,request.clientId(),request.clientType(),request.allowedScopes(),request.redirectUris());
        return responses.create("success.client.created",new ClientView(registration.client().getId(),registration.client().getClientId(),registration.client().getClientType(),registration.client().getAllowedScopes(),registration.client().getRedirectUris(),registration.client().getStatus(),registration.clientSecret()));
    }
    @PatchMapping("/{code}/oauth-clients/{clientId}") public ApiResponse<ClientView> updateClient(
            @PathVariable String code,@PathVariable String clientId,@Valid @RequestBody UpdateClientRequest request) {
        return responses.create("success.client.updated",clientView(applications.updateClient(code,clientId,request.clientType(),request.allowedScopes(),request.redirectUris(),request.status())));
    }
    private ApplicationView view(Application app) { return new ApplicationView(app.getId(),app.getCode(),app.getName(),app.getStatus(),app.isGoogleOidcEnabled());
    }
    private ClientView clientView(ApplicationOauthClient client) { return new ClientView(client.getId(),client.getClientId(),client.getClientType(),client.getAllowedScopes(),client.getRedirectUris(),client.getStatus(),null);
    }
}
