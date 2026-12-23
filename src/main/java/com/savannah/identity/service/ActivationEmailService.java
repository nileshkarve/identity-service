package com.savannah.identity.service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
@Service
public class ActivationEmailService {
    private final JavaMailSender mailSender;
    private final String from;
    private final String baseUrl;
    private final String emailChangeBaseUrl;
    public ActivationEmailService(JavaMailSender mailSender,
            @Value("${spring.mail.username:}") String from,
            @Value("${identity.activation.base-url}") String baseUrl,
            @Value("${identity.email-change.base-url:${identity.activation.base-url}}") String emailChangeBaseUrl) {
        this.mailSender=mailSender; this.from=from; this.baseUrl=baseUrl; this.emailChangeBaseUrl=emailChangeBaseUrl;
    }
    public void send(String recipient,String rawToken) throws MailException {
        if(from==null || from.isBlank()) throw new IllegalStateException("SMTP_USERNAME must be configured before sending activation mail");
        String link=UriComponentsBuilder.fromUriString(baseUrl).queryParam("token",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from); message.setTo(recipient); message.setSubject("Activate your Identity Service account");
        message.setText("Use this one-time link within 24 hours to activate your account and set your password:\n\n"+link+"\n\nIf you did not request this account, you can ignore this message.");
        mailSender.send(message);
    }

    public void sendAccountLink(String recipient,String rawToken) throws MailException {
        if(from==null || from.isBlank()) throw new IllegalStateException("SMTP_USERNAME must be configured before sending account-link mail");
        String link=UriComponentsBuilder.fromUriString(baseUrl).queryParam("accountLinkToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from); message.setTo(recipient); message.setSubject("Confirm your external identity link");
        message.setText("Use this one-time link to confirm the account link request:\n\n"+link+"\n\nIf you did not request this, ignore this message.");
        mailSender.send(message);
    }

    public void sendEmailChange(String recipient,String rawToken) throws MailException {
        if(from==null || from.isBlank()) throw new IllegalStateException("SMTP_USERNAME must be configured before sending email-change mail");
        String link=UriComponentsBuilder.fromUriString(emailChangeBaseUrl).queryParam("emailChangeToken",rawToken).build().encode().toUriString();
        SimpleMailMessage message=new SimpleMailMessage();
        message.setFrom(from); message.setTo(recipient); message.setSubject("Confirm your email address change");
        message.setText("Use this one-time link to confirm your new email address:\n\n"+link+"\n\nIf you did not request this change, ignore this message.");
        mailSender.send(message);
    }
}
