package com.savannah.identity.config;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.security.IdentityUserDetailsService;
import com.savannah.identity.security.GoogleOidcSecurityConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import java.util.ArrayList;
import java.util.Collection;
import jakarta.servlet.DispatcherType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import com.savannah.identity.security.ApplicationContextFilter;
import com.savannah.identity.security.GoogleApplicationAuthorizationRequestRepository;
import com.savannah.identity.security.GoogleApplicationAuthorizationRequestResolver;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfFilter;
@Configuration
@EnableMethodSecurity
public class IdentitySecurityConfig {
    @Bean
    FilterRegistrationBean<ApplicationContextFilter> applicationContextFilterRegistration(ApplicationContextFilter filter) {
        FilterRegistrationBean<ApplicationContextFilter> registration=new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
    @Bean PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder();
    }
    @Bean
    OAuth2AuthorizationRequestResolver googleAuthorizationRequestResolver(
            ClientRegistrationRepository registrations) {
        return new GoogleApplicationAuthorizationRequestResolver(registrations);
    }

    @Bean
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> googleAuthorizationRequestRepository(
            org.springframework.jdbc.core.JdbcOperations jdbcTemplate, java.time.Clock clock, IdentityProperties properties) {
        return new GoogleApplicationAuthorizationRequestRepository(jdbcTemplate, clock, properties);
    }

    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopes = new JwtGrantedAuthoritiesConverter();
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>(scopes.convert(jwt));
            Object roles = jwt.getClaims().get(IdentityConstants.CLAIM_ROLES);
            if (IdentityConstants.IDENTITY_CONSOLE.equals(jwt.getClaimAsString(IdentityConstants.CLAIM_APP))
                    && jwt.getAudience().contains("identity_console-api") && roles instanceof Collection<?> roleNames) {
                roleNames.stream().filter(String.class::isInstance).map(String.class::cast)
                        .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                        .forEach(authorities::add);
            }
            return authorities;
        });
        return converter;
    }

    @Bean SecurityFilterChain identitySecurityFilterChain(HttpSecurity http,IdentityUserDetailsService users,
            GoogleOidcSecurityConfigurer googleConfigurer,
            JwtAuthenticationConverter jwtAuthenticationConverter) throws Exception {
        http.userDetailsService(users).cors(Customizer.withDefaults());
        configureCsrf(http);
        configureRequestRules(http);
        http.formLogin(form -> form.disable())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter)));
        googleConfigurer.configure(http);
        return http.build();
    }

    private void configureCsrf(HttpSecurity http) throws Exception {
        CookieCsrfTokenRepository csrfRepo = CookieCsrfTokenRepository.withHttpOnlyFalse();
        csrfRepo.setCookiePath("/");
        http.csrf(csrf -> csrf.csrfTokenRepository(csrfRepo)
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                .ignoringRequestMatchers("/api/v1/public/password-resets", "/api/v1/public/password-resets/complete"));
    }

    private void configureRequestRules(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                .requestMatchers("/api/v1/public/**","/api/v1/csrf","/actuator/health/**","/v3/api-docs/**","/swagger-ui/**","/swagger-ui.html").permitAll()
                .requestMatchers(request -> request.getRequestURI()
                        .startsWith(request.getContextPath() + "/oauth2/authorization/")).permitAll()
                .requestMatchers("/api/v1/authentication-sessions").permitAll()
                .requestMatchers("/api/v1/admin/users/**","/api/v1/admin/roles").hasRole("IDENTITY_SERVICE_ADMIN")
                .requestMatchers("/api/v1/applications/**").hasAnyRole("IDENTITY_SERVICE_ADMIN","IDENTITY_SERVICE_USER")
                .requestMatchers("/api/v1/users/me").authenticated()
                .anyRequest().authenticated());
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, ApplicationContextFilter applicationContextFilter) throws Exception {
        http.oauth2AuthorizationServer(config -> config.oidc(Customizer.withDefaults()));
        var server = http.getConfigurer(org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer.class);
        http.securityMatcher(server.getEndpointsMatcher())
                .cors(Customizer.withDefaults())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .oauth2ResourceServer(resource -> resource.jwt(Customizer.withDefaults()))
                .addFilterBefore(applicationContextFilter, CsrfFilter.class);
        return http.build();
    }

}