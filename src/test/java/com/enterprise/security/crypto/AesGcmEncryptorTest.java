package com.enterprise.security.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class AesGcmEncryptorTest {

    private AesGcmEncryptor encryptor;
    private String aesKeyBase64;

    @BeforeEach
    void setUp() {
        encryptor = new AesGcmEncryptor();
        // Generate a 32-byte key for AES-256
        byte[] keyBytes = new byte[32];
        for(int i=0; i<32; i++) {
            keyBytes[i] = (byte) i;
        }
        aesKeyBase64 = Base64.getEncoder().encodeToString(keyBytes);
    }

    @Test
    void testEncryptDecrypt() {
        String plainText = "Strictly Confidential Enterprise Data";
        
        String cipherText = encryptor.encrypt(plainText, aesKeyBase64);
        assertNotNull(cipherText);
        assertNotEquals(plainText, cipherText);
        
        String decrypted = encryptor.decrypt(cipherText, aesKeyBase64);
        assertEquals(plainText, decrypted);
    }

    @Test
    void testTamperedCipherTextThrowsException() {
        String plainText = "Secret Message";
        String cipherText = encryptor.encrypt(plainText, aesKeyBase64);
        
        // Tamper with the cipher text (Base64 decode, modify, encode)
        byte[] cipherBytes = Base64.getDecoder().decode(cipherText);
        cipherBytes[cipherBytes.length - 1] ^= 1; // Flip a bit at the end
        String tamperedCipherText = Base64.getEncoder().encodeToString(cipherBytes);
        
        assertThrows(RuntimeException.class, () -> {
            encryptor.decrypt(tamperedCipherText, aesKeyBase64);
        });
    }

    @Test
    void testDeriveKeyFromPassword() {
        String password = "SuperSecretPassword123!";
        byte[] saltBytes = new byte[32];
        String salt = Base64.getEncoder().encodeToString(saltBytes);
        
        String derivedKey = encryptor.deriveKeyFromPassword(password, salt);
        assertNotNull(derivedKey);
        
        // Ensure that deriving again with same inputs produces the same key
        String derivedKey2 = encryptor.deriveKeyFromPassword(password, salt);
        assertEquals(derivedKey, derivedKey2);
    }
}
