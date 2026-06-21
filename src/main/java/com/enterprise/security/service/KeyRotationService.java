package com.enterprise.security.service;

import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.provider.SecretStorageProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

@Service
public class KeyRotationService {

    private final KeyGeneratorService keyGeneratorService;
    private final List<SecretStorageProvider> storageProviders;

    public KeyRotationService(KeyGeneratorService keyGeneratorService, List<SecretStorageProvider> storageProviders) {
        this.keyGeneratorService = keyGeneratorService;
        this.storageProviders = storageProviders;
    }

    /**
     * Rotates security keys by generating new ones and storing them in all available providers.
     * 
     * @return The new key version identifier and the newly generated keys.
     */
    public SecurityKeys rotateKeys() {
        // Defaulting to AES_256 for rotation, or could accept as param
        SecurityKeys newKeys = keyGeneratorService.generateKeys(com.enterprise.security.model.CryptoAlgorithm.AES_256);
        
        // Generate a new version identifier, could be a timestamp or a sequential number
        String newVersion = "v" + Instant.now().toEpochMilli();
        
        // Store the new keys in all configured storage providers
        for (SecretStorageProvider provider : storageProviders) {
            provider.storeKeys(newKeys, newVersion);
        }
        
        return newKeys;
    }
}
