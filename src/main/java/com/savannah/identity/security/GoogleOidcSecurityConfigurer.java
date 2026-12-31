package com.savannah.identity.security;

import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.SecurityAuditService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class GoogleOidcSecurityConfigurer {
    private final GoogleOidcLoginSuccessHandler successHandler;
    private final GoogleOidcFailureHandler failureHandler;
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;
    private final ProblemDetailResponseWriter problems;
    private final OAuth2AuthorizationRequestResolver resolver;
    private final AuthorizationRequestRepository<OAuth2AuthorizationRequest> repository;

    public void configure(HttpSecurity http) throws Exception {
        http.oauth2Login(oauth -> oauth.authorizationEndpoint(endpoint -> endpoint
                .authorizationRequestResolver(resolver).authorizationRequestRepository(repository))
                .successHandler(successHandler).failureHandler(failureHandler));
        http.addFilterBefore(new GoogleInitiationFilter(applications, audit, problems), OAuth2AuthorizationRequestRedirectFilter.class);
    }
}
