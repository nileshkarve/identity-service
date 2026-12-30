package com.savannah.identity.controller;

import com.savannah.identity.service.IdempotencyConflictException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.MDC;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;

@RestControllerAdvice
public class ApiExceptionHandler {
    private final MessageSource messages;
    private final Clock clock;
    public ApiExceptionHandler(MessageSource messages,Clock clock) { this.messages=messages;
     this.clock=clock;
    }
    @ExceptionHandler(com.savannah.identity.service.ApplicationLinkException.class)
    ResponseEntity<ProblemDetail> invalidLink(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.UNPROCESSABLE_CONTENT, "application_link_invalid", "Application link is not configured", request);
    }
    @ExceptionHandler(com.savannah.identity.service.RegistrationCooldownException.class)
    ResponseEntity<ProblemDetail> cooldown(com.savannah.identity.service.RegistrationCooldownException ex, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", Long.toString(ex.getRetryAfter()))
                .body(problem(HttpStatus.TOO_MANY_REQUESTS, "registration_cooldown", ex.getMessage(), request).getBody());
    }
    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<ProblemDetail> badRequest(IllegalArgumentException ex,HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST,"error.validation",ex.getMessage(),request);
    }
    @ExceptionHandler(IllegalStateException.class)
    ResponseEntity<ProblemDetail> conflict(IllegalStateException ex,HttpServletRequest request) {
        return problem(HttpStatus.CONFLICT,"error.generic",ex.getMessage(),request);
    }
    @ExceptionHandler(IdempotencyConflictException.class)
    ResponseEntity<ProblemDetail> idempotencyConflict(IdempotencyConflictException ex,HttpServletRequest request) {
        return problem(HttpStatus.CONFLICT,"error.generic",ex.getMessage(),request);
    }
    @ExceptionHandler({MethodArgumentNotValidException.class,HttpMessageNotReadableException.class})
    ResponseEntity<ProblemDetail> validation(Exception ex,HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST,"error.validation","Request validation failed",request);
    }
    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<ProblemDetail> forbidden(AccessDeniedException ex,HttpServletRequest request) {
        return problem(HttpStatus.FORBIDDEN,"error.forbidden","Forbidden",request);
    }
    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<ProblemDetail> unauthenticated(AuthenticationException ex, HttpServletRequest request) {
        return problem(HttpStatus.UNAUTHORIZED, "error.unauthorized", "Authentication failed", request);
    }
    @ExceptionHandler(Exception.class)
    ResponseEntity<ProblemDetail> internal(Exception ex,HttpServletRequest request) {
        return problem(HttpStatus.INTERNAL_SERVER_ERROR,"error.generic","Request failed",request);
    }
    private ResponseEntity<ProblemDetail> problem(HttpStatus status,String code,String fallback,HttpServletRequest request) {
        Locale locale=LocaleContextHolder.getLocale();
        String detail=messages.getMessage(code,null,fallback,locale);
        ProblemDetail body=ProblemDetail.forStatusAndDetail(status,detail);
        body.setTitle(messages.getMessage(code,null,status.getReasonPhrase(),locale));
        body.setInstance(java.net.URI.create(request.getRequestURI()));
        body.setProperty("errorCode",code);
        body.setProperty("timestamp",Instant.now(clock));
        body.setProperty("correlationId",MDC.get("correlationId"));
        return ResponseEntity.status(status).body(body);
    }
}
