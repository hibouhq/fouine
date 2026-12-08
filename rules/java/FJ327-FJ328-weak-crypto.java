package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class CryptoFixture {
    public void testCrypto() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        // ruleid: FJ327
        kpg.initialize(1024);
        // ruleid: FJ327
        kpg.initialize(512);
        // ok: FJ327
        kpg.initialize(2048);
        // ok: FJ327
        kpg.initialize(4096);

        // ruleid: FJ328
        MessageDigest.getInstance("MD5");
        // ruleid: FJ328
        MessageDigest.getInstance("SHA-1");
        // ok: FJ328
        MessageDigest.getInstance("SHA-256");
        // ok: FJ328
        MessageDigest.getInstance("SHA-512");
    }
}
