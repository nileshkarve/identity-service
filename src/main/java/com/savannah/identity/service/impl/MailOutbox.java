package com.savannah.identity.service.impl;

import com.savannah.identity.service.ChallengeService;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import static java.nio.charset.StandardCharsets.UTF_8;

@Component
public class MailOutbox {
    private final JdbcTemplate jdbc;
    private final ChallengeService challenges;
    private final ObjectMapper mapper;
    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public MailOutbox(JdbcTemplate jdbc, ChallengeService challenges, ObjectMapper mapper,
            @Value("${identity.outbox.key}") String encodedKey) {
        this.jdbc = jdbc;
        this.challenges = challenges;
        this.mapper = mapper;
        byte[] bytes = Base64.getDecoder().decode(encodedKey);
        if (bytes.length != 32) throw new IllegalStateException("Configure a 32-byte identity outbox key");
        this.key = new SecretKeySpec(bytes, "AES");
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void enqueue(SimpleMailMessage message, String token) {
        var challenge = challenges.findByRawToken(token).orElseThrow();
        String id = UUID.randomUUID().toString();
        Payload payload = new Payload(message.getFrom(), message.getTo()[0], message.getSubject(), message.getText(), token);
        jdbc.update("INSERT INTO MAIL_OUTBOX (ID, PAYLOAD, AVAILABLE_AT, EXPIRES_AT, ATTEMPTS, STATUS) "
                        + "VALUES (?, ?, ?, ?, 0, 'PENDING')", id, encrypt(id, payload),
                Timestamp.from(challenges.clock().instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)), Timestamp.from(challenge.getExpiresAt()));
    }

    private String encrypt(String id, Payload payload) {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        var encoder = Base64.getEncoder();
        return encoder.encodeToString(nonce) + "." + encoder.encodeToString(
                transform(id, nonce, Cipher.ENCRYPT_MODE, mapper.writeValueAsBytes(payload)));
    }

    Payload decrypt(String id, String data) {
        String[] parts = data.split("[.]", 2);
        var decoder = Base64.getDecoder();
        byte[] bytes = transform(id, decoder.decode(parts[0]), Cipher.DECRYPT_MODE, decoder.decode(parts[1]));
        return mapper.readValue(bytes, Payload.class);
    }

    private byte[] transform(String id, byte[] nonce, int mode, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(id.getBytes(UTF_8));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Mail payload protection failed", failure);
        }
    }

    record Payload(String sender, String recipient, String subject, String body, String token) {
        SimpleMailMessage message() {
            var result = new SimpleMailMessage();
            result.setFrom(sender);
            result.setTo(recipient);
            result.setSubject(subject);
            result.setText(body);
            return result;
        }

        @Override
        public String toString() {
            return "Protected mail payload";
        }
    }
}
