package com.savannah.identity.service;
import org.springframework.mail.MailException;

public interface IdentityEmailService {
    public void send(String recipient,String rawToken) throws MailException;
    public void send(String recipient, String rawToken, String activationUrl) throws MailException;
    public void sendAccountLink(String recipient,String rawToken) throws MailException;
    public void sendEmailChange(String recipient,String rawToken) throws MailException;
    public void sendPasswordReset(String recipient, String rawToken) throws MailException;
    public void sendPasswordReset(String recipient, String rawToken, String passwordResetUrl) throws MailException;
}
