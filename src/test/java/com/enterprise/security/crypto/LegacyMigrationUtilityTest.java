package com.enterprise.security.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class LegacyMigrationUtilityTest {

    private LegacyMigrationUtility legacyMigrationUtility;
    private AesGcmEncryptor aesGcmEncryptor;
    private String newAesKeyBase64;

    @BeforeEach
    void setUp() {
        aesGcmEncryptor = new AesGcmEncryptor();
        legacyMigrationUtility = new LegacyMigrationUtility(aesGcmEncryptor);
        
        byte[] keyBytes = new byte[32];
        newAesKeyBase64 = Base64.getEncoder().encodeToString(keyBytes);
    }

    @Test
    void testMigration() throws Exception {
        // Setup legacy data
        String plainText = "Legacy Confidential Data";
        String legacyPassword = "oldPassword123";
        byte[] legacySalt = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
        int legacyIterations = 1000;

        // Encrypt with PBEWithMD5AndDES manually
        PBEKeySpec pbeKeySpec = new PBEKeySpec(legacyPassword.toCharArray());
        SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        SecretKey pbeKey = keyFactory.generateSecret(pbeKeySpec);
        PBEParameterSpec pbeParamSpec = new PBEParameterSpec(legacySalt, legacyIterations);
        
        Cipher cipher = Cipher.getInstance("PBEWithMD5AndDES");
        cipher.init(Cipher.ENCRYPT_MODE, pbeKey, pbeParamSpec);
        String legacyCipherText = Base64.getEncoder().encodeToString(cipher.doFinal(plainText.getBytes()));

        // Perform Migration
        String newAesCipherText = legacyMigrationUtility.migrateToAesGcm(
                legacyCipherText, legacyPassword, legacySalt, legacyIterations, newAesKeyBase64);

        assertNotNull(newAesCipherText);
        assertNotEquals(legacyCipherText, newAesCipherText);

        // Verify it can be decrypted with the new AesGcmEncryptor
        String decrypted = aesGcmEncryptor.decrypt(newAesCipherText, newAesKeyBase64);
        assertEquals(plainText, decrypted);
    }
}
