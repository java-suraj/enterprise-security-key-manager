package com.enterprise.security.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Type-safe JWT settings used for token signing and metadata exposure.
 */
@ConfigurationProperties(prefix = "security.jwt")
public record JwtSigningProperties(
        String signingAlgorithm
) {
}

