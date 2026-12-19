package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class CryptoFixture {
    public void testCrypto() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        // ruleid: H-JAVA-011
        kpg.initialize(1024);
        // ruleid: H-JAVA-011
        kpg.initialize(512);
        // ok: H-JAVA-011
        kpg.initialize(2048);
        // ok: H-JAVA-011
        kpg.initialize(4096);

        // ruleid: H-JAVA-012
        MessageDigest.getInstance("MD5");
        // ruleid: H-JAVA-012
        MessageDigest.getInstance("SHA-1");
        // ok: H-JAVA-012
        MessageDigest.getInstance("SHA-256");
        // ok: H-JAVA-012
        MessageDigest.getInstance("SHA-512");
        // ruleid: H-JAVA-012
        java.security.MessageDigest.getInstance("sha1");
        // ok: H-JAVA-012
        java.security.MessageDigest.getInstance("SHA-256");
        // ok: H-JAVA-012
        other.MessageDigest.getInstance("MD5");
    }
}
