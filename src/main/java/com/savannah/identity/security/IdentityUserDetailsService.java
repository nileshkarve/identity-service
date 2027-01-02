package com.savannah.identity.security;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.*;
import com.savannah.identity.service.AccountAccessService;
import com.savannah.identity.repository.*;
import java.util.List;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import lombok.RequiredArgsConstructor;
@Service
@RequiredArgsConstructor
public class IdentityUserDetailsService implements UserDetailsService {
    private final AccountAccessService access;
    private final IdentityUserRoleRepository userRoles;
    @Override @Transactional(readOnly=true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        IdentityUser user=access.users().findByEmail(username).filter(u->u.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        Application console=access.applications().findByCode(IdentityConstants.IDENTITY_CONSOLE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationAccount account=access.accounts().findByIdentityUserIdAndApplicationId(user.getId(),console.getId())
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(),IdentityConstants.PASSWORD)
                .filter(method->method.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        ApplicationPasswordCredential credential=access.credentials().findByApplicationAccountId(account.getId())
                .filter(c->c.getStatus()==EntityStatus.ACTIVE).orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
        List<SimpleGrantedAuthority> authorities=userRoles.findRoleCodesByIdentityUserId(user.getId()).stream()
                .map(code->new SimpleGrantedAuthority("ROLE_"+code)).toList();
        return new IdentityUserDetails(user.getId(),user.getEmail(),credential.getPasswordHash(),authorities);
    }
}
