package com.savannah.identity.dto;
import java.time.Instant;
public record ApiResponse<T>(String messageCode,String message,Instant timestamp,T data) {}
