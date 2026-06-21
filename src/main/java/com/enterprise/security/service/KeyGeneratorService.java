package com.enterprise.security.service;

import com.enterprise.security.model.CryptoAlgorithm;
import com.enterprise.security.model.SecurityKeys;

public interface KeyGeneratorService {
    SecurityKeys generateKeys(CryptoAlgorithm algorithm);
}
