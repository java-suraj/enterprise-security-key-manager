package com.enterprise.security.crypto;

import com.enterprise.security.config.JwtSigningProperties;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JwtTokenProviderTest {

    private JwtTokenProvider jwtTokenProvider;
    private String jwtSecretBase64;

    @BeforeEach
    void setUp() {
        jwtTokenProvider = new JwtTokenProvider(new JwtSigningProperties("HS512"));
        // Generate a 64-byte key for HS512
        byte[] keyBytes = new byte[64];
        for(int i=0; i<64; i++) {
            keyBytes[i] = (byte) i;
        }
        jwtSecretBase64 = Base64.getEncoder().encodeToString(keyBytes);
    }

    @Test
    void testConfiguredSigningAlgorithmExposed() {
        assertEquals("HS512", jwtTokenProvider.getSigningAlgorithmName());
    }

    @Test
    void testGenerateAndValidateAccessToken() {
        String token = jwtTokenProvider.generateAccessToken("user123", jwtSecretBase64, "v1", Map.of("role", "ADMIN"));
        assertNotNull(token);

        assertTrue(jwtTokenProvider.validateToken(token, jwtSecretBase64));

        Claims claims = jwtTokenProvider.extractAllClaims(token, jwtSecretBase64);
        assertEquals("user123", claims.getSubject());
        assertEquals("ADMIN", claims.get("role"));
    }

    @Test
    void testExtractKeyVersion() {
        String token = jwtTokenProvider.generateAccessToken("user123", jwtSecretBase64, "v2", Map.of());
        String keyVersion = jwtTokenProvider.extractKeyVersion(token);
        assertEquals("v2", keyVersion);
    }
}
