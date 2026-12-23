package com.savannah.identity.config;
import com.savannah.identity.security.IdentityUserDetailsService;
import com.savannah.identity.security.GoogleOidcLoginSuccessHandler;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
@EnableMethodSecurity
public class IdentitySecurityConfig {
    @Bean PasswordEncoder passwordEncoder() { return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); }
    @Bean SecurityFilterChain identitySecurityFilterChain(HttpSecurity http,IdentityUserDetailsService users,
            GoogleOidcLoginSuccessHandler googleSuccessHandler) throws Exception {
        http.userDetailsService(users)
            .csrf(csrf -> csrf.ignoringRequestMatchers(
                request -> request.getRequestURI().startsWith(request.getContextPath()+"/api/v1/public/activations"),
                request -> {
                    String authorization=request.getHeader("Authorization");
                    return authorization!=null && authorization.startsWith("Basic ");
                }))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/v1/public/activations/**","/actuator/health/**","/v3/api-docs/**","/swagger-ui/**","/swagger-ui.html").permitAll()
                .requestMatchers("/api/v1/admin/users/**","/api/v1/admin/roles").hasRole("IDENTITY_SERVICE_ADMIN")
                .requestMatchers("/api/v1/applications/**").hasAnyRole("IDENTITY_SERVICE_ADMIN","IDENTITY_SERVICE_USER")
                .requestMatchers("/api/v1/users/me").authenticated()
                .anyRequest().authenticated())
            .httpBasic(Customizer.withDefaults()).formLogin(Customizer.withDefaults())
            .oauth2Login(oauth -> oauth.successHandler(googleSuccessHandler));
        return http.build();
    }
}
