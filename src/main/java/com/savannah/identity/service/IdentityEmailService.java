package com.savannah.identity.service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
@Service
public class IdentityEmailService {
    private final JavaMailSender mailSender;
    private final String from;
    private final String baseUrl;
    private final String emailChangeBaseUrl;
    private final String passwordResetBaseUrl;
    public IdentityEmailService(JavaMailSender mailSender,
            @Value("${spring.mail.username:}") String from,
            @Value("${identity.activation.base-url}") String baseUrl,
            @Value("${identity.email-change.base-url:${identity.activation.base-url}}") String emailChangeBaseUrl,
            @Value("${identity.password.reset-base-url:${identity.activation.base-url}}") String passwordResetBaseUrl) {
        this.mailSender=mailSender;
         this.from=from;
         this.baseUrl=baseUrl;
         this.emailChangeBaseUrl=emailChangeBaseUrl;
        this.passwordResetBaseUrl=passwordResetBaseUrl;
    }
    public void send(String recipient,String rawToken) throws MailException {
        send(recipient, rawToken, baseUrl);
    }
    public void send(String recipient, String rawToken, String activationUrl) throws MailException {
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(activationUrl).queryParam("token",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Activate your Identity Service account");
        message.setText("Use this one-time link within 24 hours to activate your account and set your password:\n\n"+link+"\n\nIf you did not request this account, you can ignore this message.");
        mailSender.send(message);
    }

    public void sendAccountLink(String recipient,String rawToken) throws MailException {
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(baseUrl).queryParam("accountLinkToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Confirm your external identity link");
        message.setText("Use this one-time link to confirm the account link request:\n\n"+link+"\n\nIf you did not request this, ignore this message.");
        mailSender.send(message);
    }

    public void sendEmailChange(String recipient,String rawToken) throws MailException {
        validateFrom();
        String link=UriComponentsBuilder.fromUriString(emailChangeBaseUrl).queryParam("emailChangeToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from);
         message.setTo(recipient);
        message.setSubject("Confirm your email address change");
        message.setText("Use this one-time link to confirm your new email address:\n\n"+link+"\n\nIf you did not request this change, ignore this message.");
        mailSender.send(message);
    }
    public void sendPasswordReset(String recipient, String rawToken) throws MailException {
        sendPasswordReset(recipient, rawToken, passwordResetBaseUrl);
    }
    public void sendPasswordReset(String recipient, String rawToken, String passwordResetUrl) throws MailException {
        validateFrom();
        String link = UriComponentsBuilder.fromUriString(passwordResetUrl)
                .queryParam("token", rawToken).build().encode().toUriString();
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(recipient);
        message.setSubject("Reset your Identity Service password");
        message.setText("Use this one-time link to reset your application password:\n\n" + link
                + "\nThe link expires in 15 minutes. If you did not request this, ignore this message.");
        mailSender.send(message);
    }

    private void validateFrom() {
        if (from == null || from.isBlank()) {
            throw new IllegalStateException("SMTP_USERNAME must be configured before sending identity mail");
        }
    }

}
