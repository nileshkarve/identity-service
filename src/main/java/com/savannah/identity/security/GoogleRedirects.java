package com.savannah.identity.security;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.util.UriComponentsBuilder;

public final class GoogleRedirects {
    private GoogleRedirects() { }

    public static void failure(HttpServletResponse response, String loginUrl, GoogleRedirectError error) throws IOException {
        response.sendRedirect(UriComponentsBuilder.fromUriString(loginUrl).queryParam("error", error.code())
                .build().encode().toUriString());
    }
}
