package com.savannah.identity.controller;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.dto.ApiResponse;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.stereotype.Component;
@Component
@RequiredArgsConstructor
public class ApiResponseFactory {
    private final MessageSource messages;
    private final Clock clock;
    
    public <T> ApiResponse<T> create(String code,T data) {
        Locale locale=LocaleContextHolder.getLocale();
        return new ApiResponse<>(code,messages.getMessage(code,null,code,locale),Instant.now(clock),data);
    }
}
