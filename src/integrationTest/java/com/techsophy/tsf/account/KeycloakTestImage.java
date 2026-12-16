package com.techsophy.tsf.account;

/**
 * Keycloak image used by the Testcontainers integration tests.
 * Defaults to the stock upstream image; set the KC_IMAGE environment variable
 * (for example awgment-keycloak:ci) to run the same tests against the awgment-keycloak image.
 */
public final class KeycloakTestImage {

    public static final String DEFAULT_IMAGE = "quay.io/keycloak/keycloak:26.8.3";

    private KeycloakTestImage() {
    }

    public static String name() {
        String override = System.getenv("KC_IMAGE");
        return override == null || override.isBlank() ? DEFAULT_IMAGE : override.trim();
    }
}
