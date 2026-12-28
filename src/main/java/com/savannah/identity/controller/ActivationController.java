package com.savannah.identity.controller;
import com.savannah.identity.dto.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
@RestController
@RequestMapping("/api/v1/public/activations")
@SecurityRequirements
public class ActivationController {
    private final com.savannah.identity.service.AccountActivationService activations;
    private final ApiResponseFactory responses;
    public ActivationController(com.savannah.identity.service.AccountActivationService service,ApiResponseFactory responses) {
        this.activations=service;
        this.responses=responses;
    }
    @GetMapping("/validate")
    public ApiResponse<Boolean> validate(@RequestParam @NotBlank String token) {
        if(!activations.validate(token)) throw new IllegalArgumentException("Activation link is invalid or has expired");
        return responses.create("success.activation.valid",true);
    }
    @PostMapping
    public ApiResponse<Void> activate(@Valid @RequestBody ActivationRequest request) {
        activations.activate(request.token(),request.newPassword());
        return responses.create("success.activation.complete",null);
    }
    @PostMapping("/resend")
    public ResponseEntity<ApiResponse<Void>> resend(@Valid @RequestBody ResendActivationRequest request) {
        activations.resend(request.email(),request.applicationCode());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(responses.create("success.activation.resent",null));
    }
}
