package com.enterprise.security;

import com.enterprise.security.config.JasyptEncryptorProperties;
import com.enterprise.security.config.JwtSigningProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@EnableConfigurationProperties({JasyptEncryptorProperties.class, JwtSigningProperties.class})
@SpringBootApplication
public class KeyManagerApplication {

    public static void main(String[] args) {
        // Optionally register BouncyCastle if needed globally
        // Security.addProvider(new
        // org.bouncycastle.jce.provider.BouncyCastleProvider());
        SpringApplication.run(KeyManagerApplication.class, args);
    }
}
