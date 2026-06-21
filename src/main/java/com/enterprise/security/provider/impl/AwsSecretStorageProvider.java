package com.enterprise.security.provider.impl;

import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.provider.SecretStorageProvider;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stub implementation for AWS Secrets Manager storage.
 * Normally uses AWS SDK to interact with Secrets Manager.
 */
@Service
public class AwsSecretStorageProvider implements SecretStorageProvider {

    private final Map<String, SecurityKeys> mockAwsStorage = new ConcurrentHashMap<>();

    @Override
    public void storeKeys(SecurityKeys keys, String version) {
        // AWS SecretsManagerClient.putSecretValue(...)
        mockAwsStorage.put(version, keys);
    }

    @Override
    public SecurityKeys retrieveKeys(String version) {
        // AWS SecretsManagerClient.getSecretValue(...)
        return mockAwsStorage.get(version);
    }

    @Override
    public String getProviderName() {
        return "AWS_SECRETS_MANAGER";
    }
}
