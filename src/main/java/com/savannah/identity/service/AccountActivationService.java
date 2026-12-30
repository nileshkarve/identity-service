package com.savannah.identity.service;
import com.savannah.identity.util.ValidationUtils;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface AccountActivationService {
    public boolean validate(String rawToken);
    public void activate(String rawToken,String newPassword);
    public void resend(String email,String applicationCode);
}
