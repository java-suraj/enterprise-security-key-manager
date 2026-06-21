package com.enterprise.security.provider.impl;

import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.provider.SecretStorageProvider;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stub implementation for Environment Variable storage.
 * In a real-world scenario, this might inject from System.getenv() or Spring Environment.
 */
@Service
public class EnvSecretStorageProvider implements SecretStorageProvider {

    private final Map<String, SecurityKeys> mockEnvStorage = new ConcurrentHashMap<>();

    @Override
    public void storeKeys(SecurityKeys keys, String version) {
        // Here we would typically update a properties file or export env vars (not recommended for production runtime mutation)
        mockEnvStorage.put(version, keys);
    }

    @Override
    public SecurityKeys retrieveKeys(String version) {
        return mockEnvStorage.get(version);
    }

    @Override
    public String getProviderName() {
        return "ENVIRONMENT";
    }
}
