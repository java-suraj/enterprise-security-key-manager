package com.enterprise.security.crypto;

import com.enterprise.security.config.JwtSigningProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.MacAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.Locale;

/**
 * JWT Token Provider using configured HMAC algorithm for signing tokens.
 */
@Component
public class JwtTokenProvider {

    private static final long ACCESS_TOKEN_EXPIRATION_MS = 15L * 60 * 1000; // 15 minutes
    private static final long REFRESH_TOKEN_EXPIRATION_MS = 7L * 24 * 60 * 60 * 1000; // 7 days
    private static final Set<String> ALLOWED_HMAC_ALGORITHMS = Set.of("HS256", "HS384", "HS512");

    private final MacAlgorithm signingAlgorithm;
    private final String signingAlgorithmName;

    public JwtTokenProvider(JwtSigningProperties jwtSigningProperties) {
        Objects.requireNonNull(jwtSigningProperties, "jwtSigningProperties must not be null");
        String configured = normalizeAlgorithm(jwtSigningProperties.signingAlgorithm());
        this.signingAlgorithm = resolveMacAlgorithm(configured);
        this.signingAlgorithmName = configured;
    }

    /**
     * Creates an HS512 SecretKey instance from the Base64 encoded secret.
     */
    private SecretKey getSigningKey(String jwtSecretBase64) {
        byte[] keyBytes = Base64.getDecoder().decode(jwtSecretBase64);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String getSigningAlgorithmName() {
        return signingAlgorithmName;
    }

    public String generateAccessToken(String subject, String jwtSecretBase64, String keyVersion, Map<String, Object> extraClaims) {
        return buildToken(subject, jwtSecretBase64, keyVersion, extraClaims, ACCESS_TOKEN_EXPIRATION_MS);
    }

    public String generateRefreshToken(String subject, String jwtSecretBase64, String keyVersion) {
        return buildToken(subject, jwtSecretBase64, keyVersion, Map.of("type", "refresh"), REFRESH_TOKEN_EXPIRATION_MS);
    }

    private String buildToken(String subject, String jwtSecretBase64, String keyVersion, Map<String, Object> extraClaims, long expirationMs) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMs);

        return Jwts.builder()
                .claims(extraClaims)
                .subject(subject)
                .header().add("kid", keyVersion).and()
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(getSigningKey(jwtSecretBase64), signingAlgorithm)
                .compact();
    }

    public boolean validateToken(String token, String jwtSecretBase64) {
        try {
            Jwts.parser()
                    .verifyWith(getSigningKey(jwtSecretBase64))
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (Exception ex) {
            // Log the reason for validation failure (e.g. ExpiredJwtException, SignatureException)
            return false;
        }
    }

    public Claims extractAllClaims(String token, String jwtSecretBase64) {
        return Jwts.parser()
                .verifyWith(getSigningKey(jwtSecretBase64))
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
    
    public String extractSubject(String token, String jwtSecretBase64) {
        return extractAllClaims(token, jwtSecretBase64).getSubject();
    }

    public String extractKeyVersion(String token) {
        // Parse without verifying to extract the 'kid' header before we know which key to use
        // Useful for key rotation scenarios
        String[] splitToken = token.split("\\.");
        if (splitToken.length < 2) {
            throw new IllegalArgumentException("Invalid JWT token format");
        }
        String headerJson = new String(Base64.getUrlDecoder().decode(splitToken[0]));
        // A simple extraction for 'kid'
        if (headerJson.contains("\"kid\"")) {
            int kidIndex = headerJson.indexOf("\"kid\"");
            int colonIndex = headerJson.indexOf(":", kidIndex);
            int startQuote = headerJson.indexOf("\"", colonIndex);
            int endQuote = headerJson.indexOf("\"", startQuote + 1);
            return headerJson.substring(startQuote + 1, endQuote);
        }
        return null;
    }

    private String normalizeAlgorithm(String configured) {
        if (configured == null || configured.isBlank()) {
            throw new IllegalStateException("security.jwt.signing-algorithm must be configured");
        }
        return configured.trim().toUpperCase(Locale.ROOT);
    }

    private MacAlgorithm resolveMacAlgorithm(String algorithmName) {
        if (!ALLOWED_HMAC_ALGORITHMS.contains(algorithmName)) {
            throw new IllegalStateException("Unsupported JWT HMAC algorithm: " + algorithmName);
        }
        return switch (algorithmName) {
            case "HS256" -> Jwts.SIG.HS256;
            case "HS384" -> Jwts.SIG.HS384;
            case "HS512" -> Jwts.SIG.HS512;
            default -> throw new IllegalStateException("Unsupported JWT HMAC algorithm: " + algorithmName);
        };
    }
}
