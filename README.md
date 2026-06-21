# Enterprise Security Key Manager

A production-ready Java 21 Spring Boot 3.x application for managing, generating, and rotating cryptographic keys with high security standards.

## Security Features

- Generates Cryptographically Secure Keys using `SecureRandom.getInstanceStrong()`.
- Supports AES-256 for Master and Secret Keys.
- Supports HS512 (512-bit) for JWT secrets.
- Uses `AES/GCM/NoPadding` with 12-byte random IVs and 128-bit authentication tags.
- Uses `PBKDF2WithHmacSHA256` for key derivation with 310,000 iterations.
- Provides a legacy migration utility from `PBEWithMD5AndDES` to `AES/GCM/NoPadding`.
- Strictly adheres to security rules (No MD5, DES, SHA1, ECB, static IVs, or plaintext logging).

## API Endpoints

### Generate Keys

Generates a new set of encrypted key material (IV, Secret Key, JWT Secret, and Salt) plus Jasypt password metadata.

**POST** `/api/security/generate-keys`

**Response:**
```json
{
  "jasyptPassword": "...",
  "iv": "ENC(...)",
  "secretKey": "...",
  "jwtSecret": "...",
  "salt": "..."
}
```

### Rotate Keys

Generates a new set of keys and stores them in all configured secret storage providers (Environment, Vault, AWS, Azure).

**POST** `/api/security/rotate-keys`

## Build and Run

To build the project:
```bash
mvn clean install
```

To run the application locally:
```bash
mvn spring-boot:run
```

## Docker

Build the docker image:
```bash
docker build -t enterprise-security-key-manager .
```

Run the container:
```bash
docker run -p 8080:8080 enterprise-security-key-manager
```
