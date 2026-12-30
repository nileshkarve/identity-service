package com.savannah.identity.service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;

public interface IdentityEmailService {
    public void send(String recipient,String rawToken) throws MailException;
    public void send(String recipient, String rawToken, String activationUrl) throws MailException;
    public void sendAccountLink(String recipient,String rawToken) throws MailException;
    public void sendEmailChange(String recipient,String rawToken) throws MailException;
    public void sendPasswordReset(String recipient, String rawToken) throws MailException;
    public void sendPasswordReset(String recipient, String rawToken, String passwordResetUrl) throws MailException;
}
