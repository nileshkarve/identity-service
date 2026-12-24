package com.savannah.identity.api;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/csrf")
public class CsrfController {
    @GetMapping
    public CsrfView token(CsrfToken token) { return new CsrfView(token.getHeaderName(), token.getToken()); }
    public record CsrfView(String headerName, String token) { }
}
