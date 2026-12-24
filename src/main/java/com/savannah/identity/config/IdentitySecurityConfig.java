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
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import com.savannah.identity.security.ApplicationContextFilter;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
@Configuration
@EnableMethodSecurity
public class IdentitySecurityConfig {
    @Bean
    FilterRegistrationBean<ApplicationContextFilter> applicationContextFilterRegistration(ApplicationContextFilter filter) {
        FilterRegistrationBean<ApplicationContextFilter> registration=new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
    @Bean PasswordEncoder passwordEncoder() { return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); }
    @Bean SecurityFilterChain identitySecurityFilterChain(HttpSecurity http,IdentityUserDetailsService users,
            GoogleOidcLoginSuccessHandler googleSuccessHandler) throws Exception {
        http.userDetailsService(users)
            .cors(Customizer.withDefaults())
            .csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                .ignoringRequestMatchers(
                    request -> request.getRequestURI().startsWith(request.getContextPath()+"/api/v1/public/activations"),
                    request -> {
                        String authorization=request.getHeader("Authorization");
                        return authorization!=null && authorization.startsWith("Basic ");
                    }))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/v1/public/activations/**","/api/v1/csrf","/actuator/health/**","/v3/api-docs/**","/swagger-ui/**","/swagger-ui.html").permitAll()
                .requestMatchers("/api/v1/authentication-sessions").permitAll()
                .requestMatchers("/api/v1/admin/users/**","/api/v1/admin/roles").hasRole("IDENTITY_SERVICE_ADMIN")
                .requestMatchers("/api/v1/applications/**").hasAnyRole("IDENTITY_SERVICE_ADMIN","IDENTITY_SERVICE_USER")
                .requestMatchers("/api/v1/users/me").authenticated()
                .anyRequest().authenticated())
            .httpBasic(Customizer.withDefaults()).formLogin(Customizer.withDefaults())
            .oauth2Login(oauth -> oauth.successHandler(googleSuccessHandler));
        return http.build();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, ApplicationContextFilter applicationContextFilter) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServer = new OAuth2AuthorizationServerConfigurer();
        http.securityMatcher(authorizationServer.getEndpointsMatcher())
                .with(authorizationServer, server -> server.oidc(Customizer.withDefaults()))
                .cors(Customizer.withDefaults())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .oauth2ResourceServer(resource -> resource.jwt(Customizer.withDefaults()))
                .addFilterBefore(applicationContextFilter, AuthorizationFilter.class);
        return http.build();
    }
}
