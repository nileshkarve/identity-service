package com.savannah.identity.api;

import com.savannah.identity.security.GoogleIdTokenDecoder;
import com.savannah.identity.service.AccountLinkService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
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

    public AccountLinkController(AccountLinkService links, GoogleIdTokenDecoder googleTokens) {
        this.links=links; this.googleTokens=googleTokens;
    }

    @PostMapping("/link-challenges")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void requestChallenge(@Valid @RequestBody LinkChallengeRequest request, Authentication authentication) {
        links.request(authentication.getName(), request.applicationCode());
    }

    @PostMapping("/link")
    public ResponseEntity<Void> complete(@Valid @RequestBody CompleteLinkRequest request, Authentication authentication) {
        Jwt token=googleTokens.decode(request.googleIdToken());
        boolean verified=Boolean.TRUE.equals(token.getClaims().get("email_verified"));
        boolean completed=links.complete(authentication.getName(),request.challengeToken(),token.getIssuer().toString(),
                token.getSubject(),token.getClaimAsString("email"),verified);
        return completed ? ResponseEntity.noContent().build() : ResponseEntity.badRequest().build();
    }

    @PostMapping("/unlink")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlink(@Valid @RequestBody UnlinkRequest request, Authentication authentication) {
        links.unlink(authentication.getName(),request.issuer(),request.subject());
    }

    public record LinkChallengeRequest(@NotBlank String applicationCode) {}
    public record CompleteLinkRequest(@NotBlank String challengeToken,@NotBlank @Size(max=10000) String googleIdToken) {}
    public record UnlinkRequest(@NotBlank String issuer,@NotBlank String subject) {}
}
