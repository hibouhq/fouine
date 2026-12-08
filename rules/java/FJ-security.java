package demo;

import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;

public class SecurityFixture {
    public void testCases(Object mapper, Object http, Object reg, Object parser, Object cookie, Object engine, String tok, String code) throws Exception {
        // ruleid: FJ326
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ok: FJ326
        Cipher.getInstance("AES/GCM/NoPadding");

        // ruleid: FJ295
        Object v = NoopHostnameVerifier.INSTANCE;

        // ruleid: FJ503
        mapper.enableDefaultTyping();

        // ruleid: FJ504
        Object xs = new XStream();

        // ruleid: FJ611
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();

        // ruleid: FJ917
        Object spel = new SpelExpressionParser();

        // ruleid: FJ352
        http.csrf().disable();

        // ruleid: FJ942
        reg.allowedOrigins("*");

        // ruleid: FJ347
        parser.parseClaimsJwt(tok);

        // ruleid: FJ614
        cookie.setSecure(false);
        // ok: FJ614
        cookie.setSecure(true);

        // ruleid: FJ1004
        cookie.setHttpOnly(false);
        // ok: FJ1004
        cookie.setHttpOnly(true);

        // ruleid: FJ095
        engine.eval(code);
    }
}
