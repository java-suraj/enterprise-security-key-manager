package com.enterprise.security.provider.impl;

import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.provider.SecretStorageProvider;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stub implementation for HashiCorp Vault storage.
 * Normally uses Spring Cloud Vault to write/read secrets from a Vault transit or KV engine.
 */
@Service
public class VaultSecretStorageProvider implements SecretStorageProvider {

    private final Map<String, SecurityKeys> mockVaultStorage = new ConcurrentHashMap<>();

    @Override
    public void storeKeys(SecurityKeys keys, String version) {
        // VaultTemplate.write("secret/enterprise-keys/" + version, keys);
        mockVaultStorage.put(version, keys);
    }

    @Override
    public SecurityKeys retrieveKeys(String version) {
        // return VaultTemplate.read("secret/enterprise-keys/" + version, SecurityKeys.class).getData();
        return mockVaultStorage.get(version);
    }

    @Override
    public String getProviderName() {
        return "VAULT";
    }
}
