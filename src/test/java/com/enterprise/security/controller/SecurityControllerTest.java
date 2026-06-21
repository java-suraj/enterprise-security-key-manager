package com.enterprise.security.controller;

import com.enterprise.security.model.CryptoAlgorithm;
import com.enterprise.security.model.KeyGenerationRequest;
import com.enterprise.security.model.SecurityKeys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {"jasypt.encryptor.password=testpassword123"})
class SecurityControllerTest {

    @Autowired
    private TestRestTemplate restTemplate;

    @Test
    void testGenerateKeysEndpoint() {
        KeyGenerationRequest req = new KeyGenerationRequest(CryptoAlgorithm.AES_256);
        ResponseEntity<SecurityKeys> response = restTemplate.postForEntity(
                "/api/security/generate-keys", req, SecurityKeys.class);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        SecurityKeys keys = response.getBody();
        assertNotNull(keys);

        // jasyptPassword: auto-generated, PLAIN, at least 16 chars
        assertNotNull(keys.jasyptPassword());
        assertFalse(keys.jasyptPassword().startsWith("ENC("), "jasyptPassword must be plain");
        assertTrue(keys.jasyptPassword().length() >= 16, "jasyptPassword must be at least 16 chars");

        // iv: Jasypt ENC() now — 12 bytes inside
        assertNotNull(keys.iv());
        assertTrue(keys.iv().startsWith("ENC("), "IV must be Jasypt ENC()");

        // Derived keys must be Jasypt-encrypted with the generated password
        assertTrue(keys.secretKey().startsWith("ENC("));
        assertTrue(keys.jwtSecret().startsWith("ENC("));
        assertTrue(keys.salt().startsWith("ENC("));

        assertEquals("PBEWITHHMACSHA512ANDAES_256", keys.jasyptAlgorithm());
        assertEquals("org.jasypt.iv.RandomIvGenerator", keys.jasyptIvGeneratorClassname());
        assertEquals("HS512", keys.jwtSigningAlgorithm());
        assertNotNull(keys.configProperties());
        assertEquals("PBEWITHHMACSHA512ANDAES_256", keys.configProperties().get("jasypt.encryptor.algorithm"));
        assertEquals("org.jasypt.iv.RandomIvGenerator", keys.configProperties().get("jasypt.encryptor.iv-generator-classname"));
        assertEquals("1000", keys.configProperties().get("jasypt.encryptor.key-obtention-iterations"));
        assertEquals("org.jasypt.salt.RandomSaltGenerator", keys.configProperties().get("jasypt.encryptor.salt-generator-classname"));
        assertEquals("HS512", keys.configProperties().get("security.jwt.signing-algorithm"));
    }

    @Test
    void testRotateKeysEndpoint() {
        KeyGenerationRequest req = new KeyGenerationRequest(CryptoAlgorithm.AES_256);
        ResponseEntity<SecurityKeys> response = restTemplate.postForEntity(
                "/api/security/rotate-keys", req, SecurityKeys.class);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        SecurityKeys keys = response.getBody();
        assertNotNull(keys);
        assertNotNull(keys.iv());
        assertEquals("PBEWITHHMACSHA512ANDAES_256", keys.jasyptAlgorithm());
        assertEquals("org.jasypt.iv.RandomIvGenerator", keys.jasyptIvGeneratorClassname());
        assertEquals("HS512", keys.jwtSigningAlgorithm());
        assertNotNull(keys.configProperties());
        assertEquals("HS512", keys.configProperties().get("security.jwt.signing-algorithm"));
    }
}
