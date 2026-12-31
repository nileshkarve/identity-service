package com.savannah.identity.security;

import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.SecurityAuditService;
import org.springframework.stereotype.Component;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class GoogleOidcFailureResponder {
    private final ApplicationRepository applications;
    private final ApplicationContinuation continuation;
    private final SecurityAuditService audit;
    private final ProblemDetailResponseWriter problems;

    ApplicationRepository applications() { return applications; }
    ApplicationContinuation continuation() { return continuation; }
    SecurityAuditService audit() { return audit; }
    ProblemDetailResponseWriter problems() { return problems; }
}
