package com.savannah.identity.domain;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ExternalIdentityKeyHasherTest {

    @Test
    void producesA32ByteSha256Key() {
        assertEquals(32, ExternalIdentityKeyHasher.hash(
                "https://accounts.google.com", "provider-subject-123").length);
    }

    @Test
    void sameIssuerAndSubjectProduceSameKey() {
        byte[] first = ExternalIdentityKeyHasher.hash(
                "https://accounts.google.com", "provider-subject-123");
        byte[] second = ExternalIdentityKeyHasher.hash(
                "https://accounts.google.com", "provider-subject-123");

        assertArrayEquals(first, second);
    }

    @Test
    void changingEitherValueChangesTheKey() {
        byte[] original = ExternalIdentityKeyHasher.hash("issuer-A", "subject-A");

        assertFalse(Arrays.equals(original,
                ExternalIdentityKeyHasher.hash("issuer-B", "subject-A")));
        assertFalse(Arrays.equals(original,
                ExternalIdentityKeyHasher.hash("issuer-A", "subject-B")));
    }

    @Test
    void encodesIssuerAndSubjectBoundariesWithoutAmbiguity() {
        byte[] first = ExternalIdentityKeyHasher.hash("ab", "c");
        byte[] second = ExternalIdentityKeyHasher.hash("a", "bc");

        assertFalse(Arrays.equals(first, second));
    }

    @Test
    void preservesCaseSensitiveOidcValues() {
        byte[] lowerCase = ExternalIdentityKeyHasher.hash(
                "https://issuer.example", "subject");
        byte[] upperCase = ExternalIdentityKeyHasher.hash(
                "https://issuer.example", "Subject");

        assertFalse(Arrays.equals(lowerCase, upperCase));
    }

    @Test
    void rejectsNullOrEmptyIssuerAndSubject() {
        assertThrows(IllegalArgumentException.class,
                () -> ExternalIdentityKeyHasher.hash(null, "subject"));
        assertThrows(IllegalArgumentException.class,
                () -> ExternalIdentityKeyHasher.hash("", "subject"));
        assertThrows(IllegalArgumentException.class,
                () -> ExternalIdentityKeyHasher.hash("issuer", null));
        assertThrows(IllegalArgumentException.class,
                () -> ExternalIdentityKeyHasher.hash("issuer", ""));
    }
}
