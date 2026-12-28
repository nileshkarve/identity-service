package com.savannah.identity.security;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.util.List;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class IdentityUserDetailsService implements UserDetailsService {
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
     private final ApplicationPasswordCredentialRepository credentials;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final IdentityUserRoleRepository userRoles;
    public IdentityUserDetailsService(IdentityUserRepository users,ApplicationRepository applications,
            ApplicationAccountRepository accounts,ApplicationPasswordCredentialRepository credentials,ApplicationAccountAuthMethodRepository authMethods,
            IdentityUserRoleRepository userRoles) {
        this.users=users;
         this.applications=applications;
         this.accounts=accounts;
         this.credentials=credentials;
         this.authMethods=authMethods;
         this.userRoles=userRoles;
    }
    @Override @Transactional(readOnly=true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        IdentityUser user=users.findByEmail(username).filter(u->u.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        Application console=applications.findByCode(com.savannah.identity.IdentityConstants.IDENTITY_CONSOLE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),console.getId())
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        authMethods.findByApplicationAccountIdAndMethodType(account.getId(),com.savannah.identity.IdentityConstants.PASSWORD)
                .filter(method->method.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationPasswordCredential credential=credentials.findByApplicationAccountId(account.getId())
                .filter(c->c.getStatus()==EntityStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        List<SimpleGrantedAuthority> authorities=userRoles.findRoleCodesByIdentityUserId(user.getId()).stream()
                .map(code->new SimpleGrantedAuthority("ROLE_"+code)).toList();
        return new IdentityUserDetails(user.getId(),user.getEmail(),credential.getPasswordHash(),authorities);
    }
}
