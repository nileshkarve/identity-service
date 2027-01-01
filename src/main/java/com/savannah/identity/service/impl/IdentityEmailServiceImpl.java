package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.IdentityEmailService;
import com.savannah.identity.service.ApplicationUrlValidator;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailException;

import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
@Service
public class IdentityEmailServiceImpl implements IdentityEmailService {
    private final MailOutbox outbox;
    private final String from;
    private final String baseUrl;
    private final String emailChangeBaseUrl;
    private final String passwordResetBaseUrl;
    private final ApplicationUrlValidator applicationUrlValidator;
    public IdentityEmailServiceImpl(MailOutbox outbox, @Value("${spring.mail.username:}") String from, IdentityProperties properties,
            ApplicationUrlValidator applicationUrlValidator) {
        this.outbox = outbox;
         this.from=from;
         this.baseUrl = properties.activation().baseUrl();
         this.emailChangeBaseUrl = properties.emailChange().baseUrl();
        this.passwordResetBaseUrl = properties.password().resetBaseUrl();
        this.applicationUrlValidator = applicationUrlValidator;
    }
    public void send(String recipient,String rawToken) throws MailException {
        send(recipient, rawToken, baseUrl);
    }
    public void send(String recipient, String rawToken, String activationUrl) throws MailException {
        applicationUrlValidator.validateApplicationEmailActivationUrl(activationUrl);
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(activationUrl).queryParam("token",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Activate your Identity Service account");
        message.setText("Use this one-time link within 24 hours to activate your account and set your password:\n\n"+link+"\n\nIf you did not request this account, you can ignore this message.");
        outbox.enqueue(message, rawToken);
    }

    public void sendAccountLink(String recipient,String rawToken) throws MailException {
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(baseUrl).queryParam("accountLinkToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Confirm your external identity link");
        message.setText("Use this one-time link to confirm the account link request:\n\n"+link+"\n\nIf you did not request this, ignore this message.");
        outbox.enqueue(message, rawToken);
    }

    public void sendEmailChange(String recipient,String rawToken) throws MailException {
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(emailChangeBaseUrl).queryParam("emailChangeToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Confirm your email address change");
        message.setText("Use this one-time link to confirm your new email address:\n\n"+link+"\n\nIf you did not request this change, ignore this message.");
        outbox.enqueue(message, rawToken);
    }
    public void sendPasswordReset(String recipient, String rawToken) throws MailException {
        sendPasswordReset(recipient, rawToken, passwordResetBaseUrl);
    }
    public void sendPasswordReset(String recipient, String rawToken, String passwordResetUrl) throws MailException {
        applicationUrlValidator.validateApplicationEmailActivationUrl(passwordResetUrl);
        validateFrom();
        String link = UriComponentsBuilder.fromUriString(passwordResetUrl)
                .queryParam("token", rawToken).build().encode().toUriString();
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(recipient);
        message.setSubject("Reset your Identity Service password");
        message.setText("Use this one-time link to reset your application password:\n\n" + link
                + "\nThe link expires in 15 minutes. If you did not request this, ignore this message.");
        outbox.enqueue(message, rawToken);
    }

    private void validateFrom() {
        if (from == null || from.isBlank()) {
            throw new IllegalStateException("SMTP_USERNAME must be configured before sending identity mail");
        }
    }

}
