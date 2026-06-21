package com.enterprise.security.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Type-safe binding for Jasypt encryptor settings used during key generation.
 */
@ConfigurationProperties(prefix = "jasypt.encryptor")
public record JasyptEncryptorProperties(
        String algorithm,
        String ivGeneratorClassname
) {
}

