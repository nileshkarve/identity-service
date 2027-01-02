package com.savannah.identity.security;
import com.savannah.identity.constant.IdentityConstants;

import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import jakarta.servlet.http.HttpServletRequest;

public final class GoogleApplicationAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {
    static final String APPLICATION_PARAMETER = IdentityConstants.CLAIM_APP;

    private final OAuth2AuthorizationRequestResolver delegate;

    public GoogleApplicationAuthorizationRequestResolver(ClientRegistrationRepository registrations) {
        this.delegate = new DefaultOAuth2AuthorizationRequestResolver(registrations, "/oauth2/authorization");
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        return addApplication(this.delegate.resolve(request), request);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
        return addApplication(this.delegate.resolve(request, clientRegistrationId), request);
    }

    private OAuth2AuthorizationRequest addApplication(OAuth2AuthorizationRequest authorizationRequest,
            HttpServletRequest request) {
        String applicationCode = request.getParameter(APPLICATION_PARAMETER);
        if (authorizationRequest == null || applicationCode == null || applicationCode.isBlank()) {
            return authorizationRequest;
        }
        return OAuth2AuthorizationRequest.from(authorizationRequest)
                .additionalParameters(parameters -> parameters.put(APPLICATION_PARAMETER, applicationCode.trim()))
                .build();
    }
}
