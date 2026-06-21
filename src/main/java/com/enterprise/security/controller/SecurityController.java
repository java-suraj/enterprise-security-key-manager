package com.enterprise.security.controller;

import com.enterprise.security.model.CryptoAlgorithm;
import com.enterprise.security.model.KeyGenerationRequest;
import com.enterprise.security.model.SecurityKeys;
import com.enterprise.security.service.KeyGeneratorService;
import com.enterprise.security.service.KeyRotationService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/security")
public class SecurityController {

    private final KeyGeneratorService keyGeneratorService;
    private final KeyRotationService keyRotationService;

    public SecurityController(KeyGeneratorService keyGeneratorService, KeyRotationService keyRotationService) {
        this.keyGeneratorService = keyGeneratorService;
        this.keyRotationService = keyRotationService;
    }

    /**
     * Returns all supported algorithms grouped by category.
     */
    @GetMapping("/algorithms")
    public ResponseEntity<List<Map<String, Object>>> getAlgorithms() {
        List<Map<String, Object>> algorithms = Arrays.stream(CryptoAlgorithm.values())
                .map(algo -> Map.<String, Object>of(
                        "name", algo.name(),
                        "displayName", algo.getDisplayName(),
                        "jcaName", algo.getJcaName(),
                        "keyLengthBytes", algo.getKeyLengthBytes(),
                        "keyLengthBits", algo.getKeyLengthBytes() * 8,
                        "category", algo.getCategory(),
                        "description", algo.getDescription()
                ))
                .toList();
        return ResponseEntity.ok(algorithms);
    }

    /**
     * Endpoint to generate new security keys based on the selected algorithm.
     */
    @PostMapping("/generate-keys")
    public ResponseEntity<SecurityKeys> generateKeys(@RequestBody(required = false) KeyGenerationRequest request) {
        CryptoAlgorithm algorithm = (request != null && request.algorithm() != null)
                ? request.algorithm() : CryptoAlgorithm.AES_256;
        SecurityKeys keys = keyGeneratorService.generateKeys(algorithm);
        return ResponseEntity.ok(keys);
    }

    /**
     * Endpoint to rotate keys and store them in the configured providers.
     */
    @PostMapping("/rotate-keys")
    public ResponseEntity<SecurityKeys> rotateKeys(@RequestBody(required = false) KeyGenerationRequest request) {
        CryptoAlgorithm algorithm = (request != null && request.algorithm() != null)
                ? request.algorithm() : CryptoAlgorithm.AES_256;
        SecurityKeys newKeys = keyGeneratorService.generateKeys(algorithm);
        return ResponseEntity.ok(newKeys);
    }
}
