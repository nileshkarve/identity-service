package com.savannah.identity.security;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

public final class GoogleApplicationAuthorizationRequestRepository
        implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    public static final String APPLICATION_CODE_ATTRIBUTE =
            GoogleApplicationAuthorizationRequestRepository.class.getName() + ".applicationCode";

    private final AuthorizationRequestRepository<OAuth2AuthorizationRequest> delegate =
            new HttpSessionOAuth2AuthorizationRequestRepository();

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        return delegate.loadAuthorizationRequest(request);
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest,
            HttpServletRequest request, HttpServletResponse response) {
        delegate.saveAuthorizationRequest(authorizationRequest, request, response);
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
            HttpServletResponse response) {
        OAuth2AuthorizationRequest authorizationRequest = delegate.loadAuthorizationRequest(request);
        if (authorizationRequest != null) {
            Object applicationCode = authorizationRequest.getAdditionalParameters().get(IdentityConstants.CLAIM_APP);
            if (applicationCode instanceof String value && !value.isBlank()) {
                request.setAttribute(APPLICATION_CODE_ATTRIBUTE, value);
            }
        }
        return delegate.removeAuthorizationRequest(request, response);
    }
}
