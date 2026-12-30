package com.savannah.identity.service;

import com.savannah.identity.security.GoogleRedirectError;

public class GoogleProvisioningException extends RuntimeException {
    private final GoogleRedirectError error;
    public GoogleProvisioningException(GoogleRedirectError error) {
        super(error.code());
        this.error = error;
    }
    public GoogleRedirectError error() { return error; }
}
