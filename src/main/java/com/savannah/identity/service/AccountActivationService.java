package com.savannah.identity.service;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;

public interface AccountActivationService {
    public boolean validate(String rawToken);
    public void activate(String rawToken,String newPassword);
    public void resend(String email,String applicationCode);
}
