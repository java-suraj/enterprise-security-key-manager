package com.enterprise.security.model;

import java.util.Map;

/**
 * DTO representing securely generated keys.
 *
 * @param jasyptPassword Auto-generated strong password used to produce all ENC() values (PLAIN – store securely)
 * @param iv             12-byte random IV for AES/GCM/NoPadding – Jasypt ENC()
 * @param secretKey      HKDF-derived 32-byte AES-256 key – Jasypt ENC()
 * @param jwtSecret      HKDF-derived 64-byte HS512 JWT secret – Jasypt ENC()
 * @param salt           32-byte HKDF context salt – Jasypt ENC()
 * @param jasyptAlgorithm Jasypt encryption algorithm used for ENC() generation
 * @param jasyptIvGeneratorClassname Jasypt IV generator class used during ENC() generation
 * @param jwtSigningAlgorithm JWT signing/verification algorithm configured for token handling
 * @param configProperties Non-secret configuration entries developers can copy into properties files
 */
public record SecurityKeys(
        String jasyptPassword,
        String iv,
        String secretKey,
        String jwtSecret,
        String salt,
        String jasyptAlgorithm,
        String jasyptIvGeneratorClassname,
        String jwtSigningAlgorithm,
        Map<String, String> configProperties
) {}
