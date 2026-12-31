package com.savannah.identity.controller;

import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.service.ApplicationLinkException;
import com.savannah.identity.service.RegistrationCooldownException;
import com.savannah.identity.service.IdempotencyConflictException;
import jakarta.persistence.OptimisticLockException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.NoSuchElementException;

@Slf4j
@RestControllerAdvice
@RequiredArgsConstructor
public class ApiExceptionHandler {
    private final MessageSource messages;
    private final Clock clock;

    @ExceptionHandler(ApplicationLinkException.class)
    ResponseEntity<ProblemDetail> invalidLink(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.UNPROCESSABLE_CONTENT, "application_link_invalid", "Application link is not configured", ex, request);
    }

    @ExceptionHandler(RegistrationCooldownException.class)
    ResponseEntity<ProblemDetail> cooldown(RegistrationCooldownException ex, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", Long.toString(ex.getRetryAfter()))
                .body(problem(HttpStatus.TOO_MANY_REQUESTS, "registration_cooldown", ex.getMessage(), ex, request).getBody());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<ProblemDetail> badRequest(IllegalArgumentException ex, HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, "error.validation", ex.getMessage(), ex, request);
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HandlerMethodValidationException.class,
            ConstraintViolationException.class, HttpMessageNotReadableException.class,
            ServletRequestBindingException.class, MethodArgumentTypeMismatchException.class})
    ResponseEntity<ProblemDetail> validation(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, "error.validation", "Request validation failed", ex, request);
    }

    @ExceptionHandler({IllegalStateException.class, IdempotencyConflictException.class,
            ObjectOptimisticLockingFailureException.class, OptimisticLockException.class})
    ResponseEntity<ProblemDetail> conflict(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.CONFLICT, "error.conflict", "The request conflicts with the current state.", ex, request);
    }

    @ExceptionHandler({NoSuchElementException.class, NoResourceFoundException.class})
    ResponseEntity<ProblemDetail> missing(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.NOT_FOUND, "error.notFound", "The requested resource was not found.", ex, request);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    ResponseEntity<ProblemDetail> method(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.METHOD_NOT_ALLOWED, "error.methodNotAllowed", "HTTP method is not supported.", ex, request);
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    ResponseEntity<ProblemDetail> media(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "error.mediaTypeNotSupported", "Media type is not supported.", ex, request);
    }

    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<ProblemDetail> forbidden(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.FORBIDDEN, "error.forbidden", "Forbidden", ex, request);
    }

    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<ProblemDetail> unauthenticated(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.UNAUTHORIZED, "error.unauthorized", "Authentication failed", ex, request);
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ProblemDetail> internal(Exception ex, HttpServletRequest request) {
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, "error.generic", "Request failed", ex, request);
    }

    private ResponseEntity<ProblemDetail> problem(HttpStatus status, String code, String fallback,
            Exception ex, HttpServletRequest request) {
        if (status.is5xxServerError()) log.error("{} {} {} {}", request.getMethod(), request.getRequestURI(), status.value(), code, ex);
        else log.warn("{} {} {} {}", request.getMethod(), request.getRequestURI(), status.value(), code);
        String detail = messages.getMessage(code, null, fallback, LocaleContextHolder.getLocale());
        ProblemDetail body = ProblemDetail.forStatusAndDetail(status, detail);
        body.setTitle(status.getReasonPhrase());
        body.setInstance(URI.create(request.getRequestURI()));
        body.setProperty("errorCode", code);
        body.setProperty("timestamp", Instant.now(clock));
        body.setProperty("correlationId", MDC.get(IdentityConstants.MDC_CORRELATION_ID));
        return ResponseEntity.status(status).body(body);
    }
}
