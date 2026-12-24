package com.savannah.identity.api;
import com.savannah.identity.domain.Application;
import com.savannah.identity.domain.ApplicationOauthClient;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.service.ApplicationService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;
@RestController @RequestMapping("/api/v1/applications")
public class ApplicationController {
    private final ApplicationService applications; private final ApiResponseFactory responses;
    public ApplicationController(ApplicationService applications,ApiResponseFactory responses) { this.applications=applications; this.responses=responses; }
    @GetMapping public ApiResponse<java.util.List<ApplicationView>> list() { return responses.create("success.application.listed",applications.list().stream().map(this::view).toList()); }
    @PostMapping public ApiResponse<ApplicationView> create(@Valid @RequestBody CreateApplicationRequest request) { return responses.create("success.application.created",view(applications.create(request.code(),request.name()))); }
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
        return responses.create("success.client.created",clientView(applications.updateClient(code,clientId,request.clientType(),request.allowedScopes(),request.redirectUris(),request.status())));
    }
    private ApplicationView view(Application app) { return new ApplicationView(app.getId(),app.getCode(),app.getName(),app.getStatus(),app.isGoogleOidcEnabled()); }
    private ClientView clientView(ApplicationOauthClient client) { return new ClientView(client.getId(),client.getClientId(),client.getClientType(),client.getAllowedScopes(),client.getRedirectUris(),client.getStatus(),null); }
    public record CreateApplicationRequest(@NotBlank @Pattern(regexp="[A-Za-z][A-Za-z0-9_]{1,63}") String code,@NotBlank String name) {}
    public record UpdateApplicationRequest(@NotBlank String name,EntityStatus status,Boolean googleOidcEnabled) {}
    public record CreateClientRequest(@NotBlank String clientId,@NotBlank String clientType,String allowedScopes,String redirectUris) {}
    public record UpdateClientRequest(@NotBlank String clientType,String allowedScopes,String redirectUris,EntityStatus status) {}
    public record ApplicationView(UUID id,String code,String name,EntityStatus status,boolean googleOidcEnabled) {}
    public record ClientView(UUID id,String clientId,String clientType,String allowedScopes,String redirectUris,EntityStatus status,String clientSecret) {}
}
