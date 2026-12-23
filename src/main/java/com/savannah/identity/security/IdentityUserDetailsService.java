package com.savannah.identity.security;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.*;
import java.util.List;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class IdentityUserDetailsService implements UserDetailsService {
    private final IdentityUserRepository users; private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts; private final ApplicationPasswordCredentialRepository credentials; private final ApplicationAccountAuthMethodRepository authMethods;
    private final IdentityUserRoleRepository userRoles; private final IdentityRoleRepository roles;
    public IdentityUserDetailsService(IdentityUserRepository users,ApplicationRepository applications,
            ApplicationAccountRepository accounts,ApplicationPasswordCredentialRepository credentials,ApplicationAccountAuthMethodRepository authMethods,
            IdentityUserRoleRepository userRoles,IdentityRoleRepository roles) {
        this.users=users; this.applications=applications; this.accounts=accounts; this.credentials=credentials; this.authMethods=authMethods; this.userRoles=userRoles; this.roles=roles;
    }
    @Override @Transactional(readOnly=true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        IdentityUser user=users.findByEmailIgnoreCase(username).filter(u->u.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        Application console=applications.findByCode("IDENTITY_CONSOLE").orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),console.getId())
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        authMethods.findByApplicationAccountIdAndMethodType(account.getId(),"PASSWORD")
                .filter(method->method.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationPasswordCredential credential=credentials.findByApplicationAccountId(account.getId())
                .filter(c->c.getStatus()==EntityStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        List<SimpleGrantedAuthority> authorities=userRoles.findByIdentityUserId(user.getId()).stream()
                .map(IdentityUserRole::getIdentityRoleId).map(roles::findById).flatMap(java.util.Optional::stream)
                .map(IdentityRole::getRoleCode).map(code->new SimpleGrantedAuthority("ROLE_"+code)).toList();
        return new IdentityUserDetails(user.getId(),user.getEmail(),credential.getPasswordHash(),authorities);
    }
}
