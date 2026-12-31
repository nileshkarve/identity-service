package com.savannah.identity.service;

public interface EmailChangeService {
    public void request(String authenticatedEmail, String newEmail);
    public boolean complete(String authenticatedEmail, String rawToken);
}
