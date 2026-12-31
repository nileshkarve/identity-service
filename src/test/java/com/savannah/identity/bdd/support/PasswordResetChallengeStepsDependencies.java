package com.savannah.identity.bdd.support;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.ApplicationPasswordService;
import com.savannah.identity.service.ChallengeTokenService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
public final class PasswordResetChallengeStepsDependencies {
    @Component("PasswordResetChallengeStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, ApplicationRepository applications, IdentityUserRepository users, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository authMethods, ApplicationPasswordCredentialRepository credentials, IdentityChallengeRepository challenges) {}
    @Component("PasswordResetChallengeStepsDependencies1") public record Group1(ApplicationPasswordService passwords, ChallengeTokenService tokens, PasswordEncoder encoder, RecordingJavaMailSender mail) {}
}
