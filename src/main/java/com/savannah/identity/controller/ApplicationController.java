package com.savannah.identity.controller;
import com.savannah.identity.dto.*;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.service.ApplicationService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
@RestController @RequestMapping("/api/v1/applications")
@Tag(name = "Applications", description = "Manage registered applications and their browser endpoints")
public class ApplicationController {
    private final ApplicationService applications;
    private final ApiResponseFactory responses;
    public ApplicationController(ApplicationService applications,ApiResponseFactory responses) { this.applications=applications;
     this.responses=responses;
    }
    @GetMapping @Operation(summary = "List applications", description = "Lists applications with their login, activation, and password-reset URLs.")
    public ApiResponse<java.util.List<ApplicationView>> list() { return responses.create("success.application.listed",applications.list().stream().map(this::view).toList());
    }
    @PostMapping @Operation(summary = "Register an application", description = "Registers an application and its absolute HTTP(S) login, activation, and password-reset URLs.")
    public ApiResponse<ApplicationView> create(@Valid @RequestBody CreateApplicationRequest request) { return responses.create("success.application.created",view(applications.create(request.code(),request.name(),request.loginUrl(),request.activationUrl(),request.passwordResetUrl())));
    }
    @PatchMapping("/{code}") @Operation(summary = "Update an application", description = "Updates application metadata and all three browser URLs.")
    public ApiResponse<ApplicationView> update(@PathVariable String code,@Valid @RequestBody UpdateApplicationRequest request) {
        return responses.create("success.application.updated",view(applications.update(code,request.name(),request.status(),request.googleOidcEnabled(),request.loginUrl(),request.activationUrl(),request.passwordResetUrl())));
    }
    @GetMapping("/{code}/oauth-clients") @Operation(summary = "List OAuth clients", description = "Lists OAuth clients registered for the application.")
    public ApiResponse<java.util.List<ClientView>> clients(@PathVariable String code) {
        return responses.create("success.application.listed",applications.listClients(code).stream().map(this::clientView).toList());
    }
    @PostMapping("/{code}/oauth-clients") @Operation(summary = "Register an OAuth client", description = "Registers a public or confidential OAuth client for the application.")
    public ApiResponse<ClientView> createClient(@PathVariable String code,@Valid @RequestBody CreateClientRequest request) {
        var registration=applications.createClientRegistration(code,request.clientId(),request.clientType(),request.allowedScopes(),request.redirectUris());
        return responses.create("success.client.created",new ClientView(registration.client().getId(),registration.client().getClientId(),registration.client().getClientType(),registration.client().getAllowedScopes(),registration.client().getRedirectUris(),registration.client().getStatus(),registration.clientSecret()));
    }
    @PatchMapping("/{code}/oauth-clients/{clientId}") @Operation(summary = "Update an OAuth client", description = "Updates redirect URIs, scopes, or status for an application OAuth client.")
    public ApiResponse<ClientView> updateClient(
            @PathVariable String code,@PathVariable String clientId,@Valid @RequestBody UpdateClientRequest request) {
        return responses.create("success.client.updated",clientView(applications.updateClient(code,clientId,request.clientType(),request.allowedScopes(),request.redirectUris(),request.status())));
    }
    private ApplicationView view(Application app) { return new ApplicationView(app.getId(),app.getCode(),app.getName(),app.getStatus(),app.isGoogleOidcEnabled(),app.getLoginUrl(),app.getActivationUrl(),app.getPasswordResetUrl());
    }
    private ClientView clientView(ApplicationOauthClient client) { return new ClientView(client.getId(),client.getClientId(),client.getClientType(),client.getAllowedScopes(),client.getRedirectUris(),client.getStatus(),null);
    }
}
