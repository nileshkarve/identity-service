package com.savannah.identity.controller;

import com.savannah.identity.dto.*;

import com.savannah.identity.security.GoogleIdTokenDecoder;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import com.savannah.identity.service.AccountLinkService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/users/me/external-identities")
public class AccountLinkController {
    private final AccountLinkService links;
    private final GoogleIdTokenDecoder googleTokens;
    private final AuthenticatedIdentityResolver identities;

    public AccountLinkController(AccountLinkService links, GoogleIdTokenDecoder googleTokens,
            AuthenticatedIdentityResolver identities) {
        this.links=links;
        this.googleTokens=googleTokens;
        this.identities=identities;
    }

    @PostMapping("/link-challenges")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void requestChallenge(@Valid @RequestBody LinkChallengeRequest request, Authentication authentication) {
        links.request(identities.resolve(authentication).email(), request.applicationCode());
    }

    @PostMapping("/link")
    public ResponseEntity<Void> complete(@Valid @RequestBody CompleteLinkRequest request, Authentication authentication) {
        Jwt token=googleTokens.decode(request.googleIdToken());
        boolean verified=Boolean.TRUE.equals(token.getClaims().get("email_verified"));
        boolean completed=links.complete(identities.resolve(authentication).email(),request.challengeToken(),token.getIssuer().toString(),
                token.getSubject(),token.getClaimAsString("email"),verified);
        return completed ? ResponseEntity.noContent().build() : ResponseEntity.badRequest().build();
    }

    @PostMapping("/unlink")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlink(@Valid @RequestBody UnlinkRequest request, Authentication authentication) {
        links.unlink(identities.resolve(authentication).email(),request.issuer(),request.subject());
    }

}
