package com.savannah.identity.controller;

import com.savannah.identity.dto.*;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;

@RestController
@RequestMapping("/api/v1/csrf")
@SecurityRequirements
public class CsrfController {
    @GetMapping
    public CsrfView token(CsrfToken token) { return new CsrfView(token.getHeaderName(), token.getToken());
    }
}
