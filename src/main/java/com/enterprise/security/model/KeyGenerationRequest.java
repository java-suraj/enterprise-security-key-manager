package com.enterprise.security.model;

public record KeyGenerationRequest(
        CryptoAlgorithm algorithm
) {}
