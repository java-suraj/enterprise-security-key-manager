package com.enterprise.security.provider;

import com.enterprise.security.model.SecurityKeys;

/**
 * Interface for securely storing and retrieving enterprise security keys.
 */
public interface SecretStorageProvider {
    
    /**
     * Store the newly generated security keys.
     *
     * @param keys    The generated keys
     * @param version The key version identifier
     */
    void storeKeys(SecurityKeys keys, String version);

    /**
     * Retrieve the keys for a specific version.
     *
     * @param version The key version identifier
     * @return The security keys
     */
    SecurityKeys retrieveKeys(String version);

    /**
     * Get the name of the provider implementation.
     */
    String getProviderName();
}
