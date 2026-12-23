package com.savannah.identity.bdd.support;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.mail.javamail.JavaMailSender;
@TestConfiguration
public class BddTestConfiguration {
    @Bean @Primary RecordingJavaMailSender recordingJavaMailSender() { return new RecordingJavaMailSender(); }
}