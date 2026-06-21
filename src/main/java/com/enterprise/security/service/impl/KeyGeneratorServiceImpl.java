package com.enterprise.security.service.impl;

import com.enterprise.security.config.JasyptEncryptorProperties;
import com.enterprise.security.config.JwtSigningProperties;
import com.enterprise.security.model.CryptoAlgorithm;
import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.service.KeyGeneratorService;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.jasypt.encryption.pbe.PooledPBEStringEncryptor;
import org.jasypt.encryption.pbe.config.SimpleStringPBEConfig;
import org.springframework.stereotype.Service;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Implements key generation with a strict derivation hierarchy:
 *
 *  1. jasyptPassword – auto-generated 32-char strong random password used for ENC() (returned PLAIN)
 *  2. internalRoot   – randomly generated internal root material (NOT returned)
 *  3. iv             – randomly generated 12 bytes for AES/GCM/NoPadding, returned Jasypt-encrypted
 *  4. salt           – randomly generated 32 bytes, returned Jasypt-encrypted
 *  5. secretKey      – HKDF-SHA256 derived from internalRoot + salt, returned Jasypt-encrypted
 *  6. jwtSecret      – HKDF-SHA256 derived from internalRoot + salt (different info), Jasypt-encrypted
 *
 *  The Jasypt encryptor is created PER REQUEST using the generated password,
 *  so no fixed environment variable is needed anymore.
 */
@Service
public class KeyGeneratorServiceImpl implements KeyGeneratorService {

    private static final int IV_LENGTH_BYTES        = 12;
    private static final int SALT_LENGTH_BYTES      = 32;
    private static final int SECRET_KEY_BYTES       = 32;  // AES-256
    private static final int JWT_KEY_BYTES          = 64;  // HS512
    private static final int JASYPT_PWD_BYTES       = 32;  // 32-byte → 43-char base64 password
    private static final String JASYPT_KEY_OBTENTION_ITERATIONS = "1000";
    private static final String JASYPT_SALT_GENERATOR_CLASSNAME = "org.jasypt.salt.RandomSaltGenerator";

    // Charset for generating a URL-safe, human-readable Jasypt password
    private static final String PWD_CHARS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=?";

    private final SecureRandom secureRandom;
    private final JasyptEncryptorProperties jasyptEncryptorProperties;
    private final JwtSigningProperties jwtSigningProperties;

    public KeyGeneratorServiceImpl(JasyptEncryptorProperties jasyptEncryptorProperties, JwtSigningProperties jwtSigningProperties) {
        this.jasyptEncryptorProperties = Objects.requireNonNull(jasyptEncryptorProperties, "jasyptEncryptorProperties must not be null");
        this.jwtSigningProperties = Objects.requireNonNull(jwtSigningProperties, "jwtSigningProperties must not be null");
        try {
            this.secureRandom = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Strong SecureRandom not available", e);
        }
    }

    @Override
    public SecurityKeys generateKeys(CryptoAlgorithm algorithm) {

        // ── Step 1: Generate strong random Jasypt password (returned plain) ──────
        String jasyptPassword = generateJasyptPassword();

        // ── Step 2: Build a per-request Jasypt encryptor using that password ─────
        PooledPBEStringEncryptor encryptor = buildEncryptor(jasyptPassword);

        // ── Step 3: Internal root material for HKDF derivation (never returned) ───
        byte[] rootKeyBytes = new byte[algorithm.getKeyLengthBytes()];
        secureRandom.nextBytes(rootKeyBytes);

        // ── Step 4: 12-byte IV for AES/GCM — Jasypt-encrypted ───────────────────
        byte[] ivBytes = new byte[IV_LENGTH_BYTES];
        secureRandom.nextBytes(ivBytes);
        String iv = jasyptEnc(encryptor, Base64.getEncoder().encodeToString(ivBytes));

        // ── Step 5: Salt (Jasypt-protected) ──────────────────────────────────────
        byte[] saltBytes = new byte[SALT_LENGTH_BYTES];
        secureRandom.nextBytes(saltBytes);
        String salt = jasyptEnc(encryptor, Base64.getEncoder().encodeToString(saltBytes));

        // ── Step 6: Derive secretKey via HKDF-SHA256 ─────────────────────────────
        byte[] secretKeyBytes = hkdfDerive(rootKeyBytes, saltBytes, "AES-SecretKey", SECRET_KEY_BYTES);
        String secretKey = jasyptEnc(encryptor, Base64.getEncoder().encodeToString(secretKeyBytes));

        // ── Step 7: Derive jwtSecret via HKDF-SHA256 ─────────────────────────────
        byte[] jwtKeyBytes = hkdfDerive(rootKeyBytes, saltBytes, "JWT-HS512-Secret", JWT_KEY_BYTES);
        String jwtSecret = jasyptEnc(encryptor, Base64.getEncoder().encodeToString(jwtKeyBytes));

        return new SecurityKeys(
                jasyptPassword,
                iv,
                secretKey,
                jwtSecret,
                salt,
                jasyptEncryptorProperties.algorithm(),
                jasyptEncryptorProperties.ivGeneratorClassname(),
                jwtSigningProperties.signingAlgorithm(),
                buildConfigProperties()
        );
    }

    // ── Helpers ───────────────────────────────────────────────────────────────────

    /**
     * Generates a cryptographically strong random password of 32 characters
     * drawn from a mix of uppercase, lowercase, digits and safe symbols.
     */
    private String generateJasyptPassword() {
        char[] chars = PWD_CHARS.toCharArray();
        StringBuilder sb = new StringBuilder(JASYPT_PWD_BYTES);
        for (int i = 0; i < JASYPT_PWD_BYTES; i++) {
            sb.append(chars[secureRandom.nextInt(chars.length)]);
        }
        return sb.toString();
    }

    /**
     * Builds a per-request Jasypt PooledPBEStringEncryptor from configured properties.
     */
    private PooledPBEStringEncryptor buildEncryptor(String password) {
        SimpleStringPBEConfig config = new SimpleStringPBEConfig();
        config.setPassword(password);
        config.setAlgorithm(jasyptEncryptorProperties.algorithm());
        config.setKeyObtentionIterations(JASYPT_KEY_OBTENTION_ITERATIONS);
        config.setPoolSize("1");
        config.setProviderName(null);
        config.setSaltGeneratorClassName(JASYPT_SALT_GENERATOR_CLASSNAME);
        config.setIvGeneratorClassName(jasyptEncryptorProperties.ivGeneratorClassname());
        config.setStringOutputType("base64");

        PooledPBEStringEncryptor encryptor = new PooledPBEStringEncryptor();
        encryptor.setConfig(config);
        return encryptor;
    }

    /** HKDF-SHA256 key derivation using BouncyCastle */
    private byte[] hkdfDerive(byte[] inputKey, byte[] salt, String info, int outputLen) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(inputKey, salt, info.getBytes()));
        byte[] out = new byte[outputLen];
        hkdf.generateBytes(out, 0, outputLen);
        return out;
    }

    /** Wrap with Jasypt ENC() format */
    private String jasyptEnc(PooledPBEStringEncryptor encryptor, String plainText) {
        return "ENC(" + encryptor.encrypt(plainText) + ")";
    }

    private Map<String, String> buildConfigProperties() {
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("jasypt.encryptor.algorithm", jasyptEncryptorProperties.algorithm());
        properties.put("jasypt.encryptor.iv-generator-classname", jasyptEncryptorProperties.ivGeneratorClassname());
        properties.put("jasypt.encryptor.key-obtention-iterations", JASYPT_KEY_OBTENTION_ITERATIONS);
        properties.put("jasypt.encryptor.salt-generator-classname", JASYPT_SALT_GENERATOR_CLASSNAME);
        properties.put("security.jwt.signing-algorithm", jwtSigningProperties.signingAlgorithm());
        return properties;
    }
}
