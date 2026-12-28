package com.savannah.identity.controller;

import com.savannah.identity.dto.*;

import com.savannah.identity.service.AuthSessionService;
import com.savannah.identity.repository.ApplicationRepository;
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
public class AuthSessionController {
    private final AuthSessionService sessions;
    private final ApplicationRepository applications;
    public AuthSessionController(AuthSessionService sessions,ApplicationRepository applications) {
        this.sessions = sessions;
        this.applications=applications;
    }

    @PostMapping
    public IssuedSession authenticate(@Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        var issued = sessions.authenticate(request.email(), request.applicationCode(), request.password(),
                httpRequest.getRemoteAddr());
        ApplicationContextCookie.set(httpRequest,httpResponse,request.applicationCode(),issued.reference(),issued.expiresAt());
        return new IssuedSession(issued.expiresAt());
    }

    @DeleteMapping
    public void revoke(@RequestParam String applicationCode,HttpServletRequest request,HttpServletResponse response) {
        String name=ApplicationContextCookie.name(applicationCode);
        String reference=request.getCookies()==null?null:java.util.Arrays.stream(request.getCookies())
                .filter(cookie->cookie.getName().equals(name)).map(jakarta.servlet.http.Cookie::getValue).findFirst().orElse(null);
        var app=applications.findByCode(applicationCode).orElse(null);
        if(reference!=null && app!=null) sessions.revoke(reference, app.getId());
        ApplicationContextCookie.clear(request,response,applicationCode);
    }
}
