package com.enterprise.security.provider.impl;

import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.provider.SecretStorageProvider;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stub implementation for Azure Key Vault storage.
 * Normally uses Azure SDK to interact with Key Vault.
 */
@Service
public class AzureSecretStorageProvider implements SecretStorageProvider {

    private final Map<String, SecurityKeys> mockAzureStorage = new ConcurrentHashMap<>();

    @Override
    public void storeKeys(SecurityKeys keys, String version) {
        // SecretClient.setSecret(...)
        mockAzureStorage.put(version, keys);
    }

    @Override
    public SecurityKeys retrieveKeys(String version) {
        // SecretClient.getSecret(...)
        return mockAzureStorage.get(version);
    }

    @Override
    public String getProviderName() {
        return "AZURE_KEY_VAULT";
    }
}
