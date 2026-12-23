package com.savannah.identity.api;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v1/public/activations")
public class ActivationController {
    private final AccountActivationServiceFacade facade;
    private final ApiResponseFactory responses;
    public ActivationController(com.savannah.identity.service.AccountActivationService service,ApiResponseFactory responses) {
        this.facade=new AccountActivationServiceFacade(service); this.responses=responses;
    }
    @GetMapping("/validate")
    public ApiResponse<Boolean> validate(@RequestParam @NotBlank String token) {
        if(!facade.validate(token)) throw new IllegalArgumentException("Activation link is invalid or has expired");
        return responses.create("success.activation.valid",true);
    }
    @PostMapping
    public ApiResponse<Void> activate(@Valid @RequestBody ActivationRequest request) {
        facade.activate(request.token(),request.newPassword());
        return responses.create("success.activation.complete",null);
    }
    @PostMapping("/resend")
    public ResponseEntity<ApiResponse<Void>> resend(@Valid @RequestBody ResendActivationRequest request,
            @RequestHeader(value="Idempotency-Key",required=false) String idempotencyKey) {
        facade.resend(request.email(),request.applicationCode());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(responses.create("success.activation.resent",null));
    }
    public record ActivationRequest(@NotBlank String token,@NotBlank @Size(min=12,max=128) String newPassword) {}
    public record ResendActivationRequest(@NotBlank @Email String email,@NotBlank String applicationCode) {}
    private record AccountActivationServiceFacade(com.savannah.identity.service.AccountActivationService service) {
        boolean validate(String token) { return service.validate(token); }
        void activate(String token,String password) { service.activate(token,password); }
        void resend(String email,String applicationCode) { service.resend(email,applicationCode); }
    }
}