package com.savannah.identity.api;

import com.savannah.identity.service.ApplicationAuthenticationMethodsService;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApplicationAccountAuthenticationMethodsController {
    private final ApplicationAuthenticationMethodsService methods;
    public ApplicationAccountAuthenticationMethodsController(ApplicationAuthenticationMethodsService methods) { this.methods=methods; }
    @GetMapping("/api/v1/application-accounts/{accountId}/authentication-methods")
    public List<String> methods(@PathVariable UUID accountId, Authentication authentication) {
        return methods.enabledMethods(authentication.getName(),accountId);
    }
}
