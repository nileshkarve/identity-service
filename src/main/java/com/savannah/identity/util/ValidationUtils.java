package com.savannah.identity.util;

import com.savannah.identity.constant.IdentityConstants;
import java.util.regex.Pattern;

public final class ValidationUtils {
    private static final Pattern EMAIL = Pattern.compile(IdentityConstants.EMAIL_REGEX);
    private static final Pattern MOBILE = Pattern.compile(IdentityConstants.E164_MOBILE_REGEX);
    private ValidationUtils() { }

    public static boolean isValidEmail(String email) {
        return email != null && !email.isBlank() && email.equals(email.strip()) && EMAIL.matcher(email).matches();
    }

    public static boolean isValidE164Mobile(String mobileNumber) {
        return mobileNumber != null && MOBILE.matcher(mobileNumber).matches();
    }

    public static boolean isValidPasswordLength(String password) {
        return password != null && password.length() >= IdentityConstants.MIN_PASSWORD_LENGTH
                && password.length() <= IdentityConstants.MAX_PASSWORD_LENGTH;
    }
}
