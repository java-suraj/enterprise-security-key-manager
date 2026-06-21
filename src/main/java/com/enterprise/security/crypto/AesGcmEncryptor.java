package com.enterprise.security.crypto;

import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

/**
 * AES/GCM/NoPadding Encryptor
 * <p>
 * Implements strict encryption rules:
 * - 256-bit AES keys
 * - 12-byte random IV
 * - 128-bit authentication tag
 * - Base64 encoded outputs (IV prepended to ciphertext)
 */
@Component
public class AesGcmEncryptor {

    private static final String ENCRYPT_ALGO = "AES/GCM/NoPadding";
    private static final int TAG_LENGTH_BIT = 128;
    private static final int IV_LENGTH_BYTE = 12;
    private static final int AES_KEY_BIT = 256;
    private static final String KDF_ALGO = "PBKDF2WithHmacSHA256";
    private static final int ITERATION_COUNT = 310000;

    private final SecureRandom secureRandom;

    public AesGcmEncryptor() {
        try {
            this.secureRandom = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Strong SecureRandom instance not available", e);
        }
    }

    /**
     * Encrypts plain text using the provided AES key.
     *
     * @param plainText The text to encrypt
     * @param aesKey    The 32-byte AES key (Base64 encoded)
     * @return Base64 encoded string containing: IV + Ciphertext
     */
    public String encrypt(String plainText, String aesKey) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(aesKey);
            SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

            byte[] iv = new byte[IV_LENGTH_BYTE];
            secureRandom.nextBytes(iv);
            GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);

            Cipher cipher = Cipher.getInstance(ENCRYPT_ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmParameterSpec);

            byte[] cipherText = cipher.doFinal(plainText.getBytes());

            ByteBuffer byteBuffer = ByteBuffer.allocate(iv.length + cipherText.length);
            byteBuffer.put(iv);
            byteBuffer.put(cipherText);

            return Base64.getEncoder().encodeToString(byteBuffer.array());

        } catch (Exception e) {
            throw new RuntimeException("Error occurred during encryption", e);
        }
    }

    /**
     * Decrypts ciphertext that has a prepended IV.
     *
     * @param cipherTextBase64 Base64 encoded string containing: IV + Ciphertext
     * @param aesKey           The 32-byte AES key (Base64 encoded)
     * @return The decrypted plain text
     */
    public String decrypt(String cipherTextBase64, String aesKey) {
        try {
            byte[] decode = Base64.getDecoder().decode(cipherTextBase64);
            byte[] keyBytes = Base64.getDecoder().decode(aesKey);
            SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

            ByteBuffer byteBuffer = ByteBuffer.wrap(decode);
            byte[] iv = new byte[IV_LENGTH_BYTE];
            byteBuffer.get(iv);

            byte[] cipherText = new byte[byteBuffer.remaining()];
            byteBuffer.get(cipherText);

            GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);

            Cipher cipher = Cipher.getInstance(ENCRYPT_ALGO);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmParameterSpec);

            byte[] plainText = cipher.doFinal(cipherText);
            return new String(plainText);

        } catch (Exception e) {
            // Authentication tag validation failure throws AEADBadTagException
            throw new RuntimeException("Error occurred during decryption (possibly tampered data or invalid key)", e);
        }
    }

    /**
     * Derives a 256-bit AES key from a given password and salt using PBKDF2WithHmacSHA256.
     *
     * @param password The secret password/passphrase
     * @param salt     Base64 encoded salt (32 bytes expected)
     * @return Base64 encoded 32-byte AES key
     */
    public String deriveKeyFromPassword(String password, String salt) {
        try {
            byte[] saltBytes = Base64.getDecoder().decode(salt);
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), saltBytes, ITERATION_COUNT, AES_KEY_BIT);
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGO);
            SecretKey secretKey = factory.generateSecret(spec);
            return Base64.getEncoder().encodeToString(secretKey.getEncoded());
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException("Error deriving key from password", e);
        }
    }
}
