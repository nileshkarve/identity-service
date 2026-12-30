package com.savannah.identity.service;

public class ApplicationLinkException extends RuntimeException {
    public ApplicationLinkException() { super("Application link is not configured correctly"); }
}
