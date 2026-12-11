package demo;

import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;

public class SecurityFixture {
    public void testCases(Object mapper, Object http, Object reg, Object parser, Object cookie, Object engine, String tok, String code) throws Exception {
        // ruleid: H-JAVA-013
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ok: H-JAVA-013
        Cipher.getInstance("AES/GCM/NoPadding");

        // ruleid: H-JAVA-014
        Object v = NoopHostnameVerifier.INSTANCE;

        // ruleid: H-JAVA-015
        mapper.enableDefaultTyping();

        // ruleid: H-JAVA-016
        Object xs = new XStream();

        // ruleid: H-JAVA-017
        Object spel = new SpelExpressionParser();

        // ruleid: H-JAVA-018
        http.csrf().disable();

        // ruleid: H-JAVA-019
        reg.allowedOrigins("*");

        // ruleid: H-JAVA-020
        parser.parseClaimsJwt(tok);

        // ruleid: H-JAVA-021
        cookie.setSecure(false);
        // ok: H-JAVA-021
        cookie.setSecure(true);

        // ruleid: H-JAVA-022
        cookie.setHttpOnly(false);
        // ok: H-JAVA-022
        cookie.setHttpOnly(true);

        // ruleid: H-JAVA-023
        engine.eval(code);
    }
}
