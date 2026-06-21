package com.enterprise.security.model;

/**
 * Defines the master key size for AES/GCM/NoPadding encryption.
 *
 * All encryption in this service uses AES/GCM/NoPadding with a random 12-byte IV.
 * The user selects the master key bit length here.
 * Sub-keys (secretKey, jwtSecret, salt) are always HKDF-SHA256 derived from the master key.
 *
 * REMOVED:
 *  - 3DES  → NIST deprecated (SP 800-131A)
 *  - Blowfish → no GCM mode, no AEAD, max 64-bit blocks
 *  - ARC4/RC4 → broken, prohibited by RFC 7465
 *  - RSA-seed  → asymmetric key generation is out of scope here
 *  - ChaCha20  → valid cipher, but this service is AES/GCM focused
 */
public enum CryptoAlgorithm {

    // ── AES/GCM/NoPadding — production-ready, NIST-approved ──────────────────
    AES_128(
            "AES-128-GCM",
            "AES/GCM/NoPadding",
            16,
            "128-bit master key · AES/GCM/NoPadding · fast, good for non-PCI environments"
    ),
    AES_192(
            "AES-192-GCM",
            "AES/GCM/NoPadding",
            24,
            "192-bit master key · AES/GCM/NoPadding · higher security margin"
    ),
    AES_256(
            "AES-256-GCM",
            "AES/GCM/NoPadding",
            32,
            "256-bit master key · AES/GCM/NoPadding · NIST/FIPS recommended (default)"
    ),

    // ── HKDF-SHA256 derived key sizes ─────────────────────────────────────────
    // These control the length of the master key entropy fed into HKDF.
    HKDF_SHA256_128(
            "HKDF-SHA256 / 128-bit",
            "AES/GCM/NoPadding",
            16,
            "128-bit master key entropy · HKDF-SHA256 derivation · AES-GCM sub-keys"
    ),
    HKDF_SHA256_256(
            "HKDF-SHA256 / 256-bit",
            "AES/GCM/NoPadding",
            32,
            "256-bit master key entropy · HKDF-SHA256 derivation · AES-GCM sub-keys (recommended)"
    ),
    HKDF_SHA256_512(
            "HKDF-SHA256 / 512-bit",
            "AES/GCM/NoPadding",
            64,
            "512-bit master key entropy · HKDF-SHA256 derivation · maximum sub-key material"
    ),

    // ── PBKDF2 + AES-GCM ──────────────────────────────────────────────────────
    PBKDF2_SHA256_AES(
            "PBKDF2-HmacSHA256 / AES-256-GCM",
            "AES/GCM/NoPadding",
            32,
            "256-bit key via PBKDF2-HmacSHA256 (310,000 iterations) · for password-based scenarios"
    ),
    PBKDF2_SHA512_AES(
            "PBKDF2-HmacSHA512 / AES-256-GCM",
            "AES/GCM/NoPadding",
            64,
            "512-bit key via PBKDF2-HmacSHA512 (310,000 iterations) · maximum password-based security"
    );

    private final String displayName;
    private final String jcaName;        // always AES/GCM/NoPadding
    private final int    keyLengthBytes;
    private final String description;

    CryptoAlgorithm(String displayName, String jcaName, int keyLengthBytes, String description) {
        this.displayName    = displayName;
        this.jcaName        = jcaName;
        this.keyLengthBytes = keyLengthBytes;
        this.description    = description;
    }

    public String getDisplayName()  { return displayName; }
    public String getJcaName()      { return jcaName; }
    public int    getKeyLengthBytes(){ return keyLengthBytes; }
    public int    getKeyLengthBits() { return keyLengthBytes * 8; }
    public String getDescription()  { return description; }
    /** All variants belong to the same cipher family */
    public String getCategory()     { return "AES/GCM/NoPadding"; }
}
