package com.savannah.identity.service;
import com.savannah.identity.entity.ApplicationAccount;
import java.util.UUID;

public interface ApplicationPasswordService {
    public void requestReset(String email, String applicationCode);
    public boolean completeReset(String rawToken, String newPassword);
    public void changePassword( String authenticatedEmail, UUID applicationAccountId, String currentPassword, String newPassword);
    public ApplicationAccount authenticate(String email, String applicationCode, String rawPassword, String sourceIp);
}
