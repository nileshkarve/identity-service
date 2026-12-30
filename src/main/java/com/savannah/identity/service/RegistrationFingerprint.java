package com.savannah.identity.service;
import com.savannah.identity.util.CryptoUtils;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

public interface RegistrationFingerprint {
    public byte[] create(String email, String displayName, String mobileNumber, String authMethod);
}
