package com.enterprise.security.crypto;

import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import java.util.Base64;

/**
 * Utility to migrate legacy data encrypted with PBEWithMD5AndDES to AES/GCM/NoPadding.
 */
@Component
public class LegacyMigrationUtility {

    private static final String LEGACY_ALGO = "PBEWithMD5AndDES";
    
    private final AesGcmEncryptor aesGcmEncryptor;

    public LegacyMigrationUtility(AesGcmEncryptor aesGcmEncryptor) {
        this.aesGcmEncryptor = aesGcmEncryptor;
    }

    /**
     * Decrypts ciphertext encrypted with PBEWithMD5AndDES.
     * Note: PBEWithMD5AndDES uses 8-byte salt and iteration count.
     */
    public String decryptLegacy(String cipherTextBase64, String legacyPassword, byte[] legacySalt, int legacyIterations) {
        try {
            PBEKeySpec pbeKeySpec = new PBEKeySpec(legacyPassword.toCharArray());
            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance(LEGACY_ALGO);
            SecretKey pbeKey = keyFactory.generateSecret(pbeKeySpec);

            PBEParameterSpec pbeParamSpec = new PBEParameterSpec(legacySalt, legacyIterations);

            Cipher cipher = Cipher.getInstance(LEGACY_ALGO);
            cipher.init(Cipher.DECRYPT_MODE, pbeKey, pbeParamSpec);

            byte[] cipherTextBytes = Base64.getDecoder().decode(cipherTextBase64);
            byte[] plainTextBytes = cipher.doFinal(cipherTextBytes);

            return new String(plainTextBytes);

        } catch (Exception e) {
            throw new RuntimeException("Failed to decrypt legacy data", e);
        }
    }

    /**
     * Migrates ciphertext from legacy PBEWithMD5AndDES to modern AES/GCM.
     */
    public String migrateToAesGcm(String legacyCipherTextBase64, 
                                  String legacyPassword, 
                                  byte[] legacySalt, 
                                  int legacyIterations, 
                                  String newAesKeyBase64) {
        
        String plainText = decryptLegacy(legacyCipherTextBase64, legacyPassword, legacySalt, legacyIterations);
        return aesGcmEncryptor.encrypt(plainText, newAesKeyBase64);
    }
}
