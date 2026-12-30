package com.savannah.identity.controller;
import lombok.RequiredArgsConstructor;
import java.time.Clock;

import com.savannah.identity.util.CookieUtils;

import com.savannah.identity.dto.*;

import com.savannah.identity.service.AuthSessionService;
import jakarta.validation.Valid;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import com.savannah.identity.security.ApplicationContextCookie;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;

@RestController
@RequestMapping("/api/v1/authentication-sessions")
@SecurityRequirements
@RequiredArgsConstructor
public class AuthSessionController {
    private final AuthSessionService sessions;
    private final Clock clock;
    

    @PostMapping
    public IssuedSession authenticate(@Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        var issued = sessions.authenticate(request.email(), request.applicationCode(), request.password(),
                httpRequest.getRemoteAddr());
        ApplicationContextCookie.set(httpRequest,httpResponse,request.applicationCode(),issued.reference(),issued.expiresAt(),clock.instant());
        return new IssuedSession(issued.expiresAt());
    }

    @DeleteMapping
    public void revoke(@RequestParam String applicationCode,HttpServletRequest request,HttpServletResponse response) {
        String name=ApplicationContextCookie.name(applicationCode);
        String reference=CookieUtils.findCookieValue(request, name);
        sessions.revokeByApplicationCode(reference, applicationCode);
        ApplicationContextCookie.clear(request,response,applicationCode);
    }
}
