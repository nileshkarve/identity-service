package com.savannah.identity.config;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.IdentityUserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Locale;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.LocaleResolver;
@Component("localeResolver")
public class IdentityLocaleResolver implements LocaleResolver {
    private final IdentityUserRepository users;
    public IdentityLocaleResolver(IdentityUserRepository users) { this.users=users; }
    @Override public Locale resolveLocale(HttpServletRequest request) {
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        if(auth!=null && auth.isAuthenticated() && !"anonymousUser".equals(auth.getPrincipal())) {
            IdentityUser user=users.findByEmailIgnoreCase(auth.getName()).orElse(null);
            if(user!=null && user.getPreferredLanguage()!=null && !user.getPreferredLanguage().isBlank())
                return Locale.forLanguageTag(user.getPreferredLanguage());
        }
        String header=request.getHeader("Accept-Language");
        if(header!=null) for(String item:header.split(",")) {
            String tag=item.split(";",2)[0].trim();
            if(tag.equalsIgnoreCase("hi") || tag.toLowerCase(Locale.ROOT).startsWith("hi-")) return Locale.forLanguageTag(tag);
        }
        return Locale.ENGLISH;
    }
    @Override public void setLocale(HttpServletRequest request,HttpServletResponse response,Locale locale) {
        throw new UnsupportedOperationException("Locale is resolved from profile preference and Accept-Language");
    }
}