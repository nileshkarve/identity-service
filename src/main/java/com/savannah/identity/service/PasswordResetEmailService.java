package com.savannah.identity.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class PasswordResetEmailService {

    private final JavaMailSender mailSender;
    private final String from;
    private final String baseUrl;

    public PasswordResetEmailService(
            JavaMailSender mailSender,
            @Value("${spring.mail.username}") String from,
            @Value("${identity.activation.base-url}") String baseUrl) {
        this.mailSender = mailSender;
        this.from = from;
        this.baseUrl = baseUrl;
    }

    public void send(String recipient, String rawToken) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(recipient);
        message.setSubject("Reset your Identity Service password");
        message.setText("Use this one-time link to reset your application password: "
                + baseUrl.replaceAll("/+$", "") + "/password-reset?token=" + rawToken
                + "\nThe link expires in 15 minutes. If you did not request this, ignore this message.");
        mailSender.send(message);
    }
}
