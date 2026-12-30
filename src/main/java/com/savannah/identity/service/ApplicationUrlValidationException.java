package com.savannah.identity.service;

/** Indicates that an application supplied an invalid browser endpoint. */
public class ApplicationUrlValidationException extends IllegalArgumentException {

    public ApplicationUrlValidationException(String message) {
        super(message);
    }
}
