package demo;

import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.naming.directory.SearchControls;
import javax.net.ssl.X509TrustManager;
import javax.xml.parsers.DocumentBuilderFactory;

public class SecurityFixture {
    public void testCases(Object mapper, Object http, Object reg, Object parser, Object cookie, Object engine, String tok, String code, Object other) throws Exception {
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

        // ruleid: H-JAVA-024
        Random r = new Random();
        // ruleid: H-JAVA-024
        double d = Math.random();
        // ok: H-JAVA-024
        SecureRandom sr = new SecureRandom();
        // ok: H-JAVA-024
        Object customR = new com.acme.Random();

        // ruleid: H-JAVA-026
        SearchControls scBad1 = new SearchControls(1, 0, 0, null, true, false);
        SearchControls scBad2 = new SearchControls();
        // ruleid: H-JAVA-026
        scBad2.setReturningObjFlag(true);
        // ok: H-JAVA-026
        SearchControls scOk = new SearchControls(1, 0, 0, null, false, false);
        // ok: H-JAVA-026
        other.setReturningObjFlag(true);

        // ruleid: H-JAVA-027
        GCMParameterSpec badGcm1 = new GCMParameterSpec(128, "fixed-iv-123".getBytes());
        // ruleid: H-JAVA-027
        GCMParameterSpec badGcm2 = new GCMParameterSpec(128, "0123456789ab".getBytes("UTF-8"));
        byte[] randIv = new byte[12];
        sr.nextBytes(randIv);
        // ok: H-JAVA-027
        GCMParameterSpec okGcm1 = new GCMParameterSpec(128, randIv);
        // ok: H-JAVA-027
        GCMParameterSpec okGcm2 = new GCMParameterSpec(128, loadIv());

        // ruleid: H-JAVA-028
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        // ok: H-JAVA-028
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);

        // ruleid: H-JAVA-029
        Runtime.getRuntime().exec(cmd);
    }

    private byte[] loadIv() { return new byte[12]; }

    static class BadTrustManager implements java.io.Serializable, X509TrustManager {
        // ruleid: H-JAVA-025
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}
    }

    X509TrustManager anonBad = new X509TrustManager() {
        // ruleid: H-JAVA-025
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}
    };

    static class GoodTrustManager implements X509TrustManager {
        private X509TrustManager delegate;
        // ok: H-JAVA-025
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
        }
    }

    static class RejectingTrustManager implements X509TrustManager {
        // ok: H-JAVA-025
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("rejected");
        }
    }

    void configureSpringAndTls(WebSecurityCustomizer web, SslContextBuilder netty, HttpClientBuilder apache) {
        // ruleid: H-JAVA-030
        web.ignoring().requestMatchers("/**");
        // ruleid: H-JAVA-030
        web.ignoring().antMatchers("/**");
        // ok: H-JAVA-030
        web.ignoring().requestMatchers("/health");

        // ruleid: H-JAVA-031
        netty.trustManager(InsecureTrustManagerFactory.INSTANCE);
        // ruleid: H-JAVA-031
        apache.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);
        // ok: H-JAVA-031
        netty.trustManager(TrustManagerFactory.getInstance("PKIX"));
    }

    Class<?> loadDynamic(String name, ClassLoader loader) throws Exception {
        // ruleid: H-JAVA-032
        Class.forName(name);
        // ruleid: H-JAVA-032
        Class.forName(name, false, loader);
        // ok: H-JAVA-032
        Class.forName("java.lang.String", false, loader);
        // ok: H-JAVA-032
        return Class.forName("java.lang.String");
    }

    void checkArchiveAndXml(java.util.zip.ZipInputStream zis, java.io.File destDir,
            javax.xml.stream.XMLInputFactory xif, javax.xml.parsers.DocumentBuilderFactory dbf) throws Exception {
        java.util.zip.ZipEntry entry = zis.getNextEntry();
        // ruleid: H-JAVA-033
        java.io.File target = new java.io.File(destDir, entry.getName());
        // ok: H-JAVA-033
        java.io.File safeTarget = new java.io.File(destDir, "fixed.txt");

        // ruleid: H-JAVA-034
        xif.setProperty(javax.xml.stream.XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true);
        // ok: H-JAVA-034
        xif.setProperty(javax.xml.stream.XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);

        // ruleid: H-JAVA-035
        Object hv = new NoopHostnameVerifier();

        // ruleid: H-JAVA-036
        dbf.setExpandEntityReferences(true);
        // ok: H-JAVA-036
        dbf.setExpandEntityReferences(false);
        target.getPath();
        safeTarget.getPath();
        hv.toString();
    }
}
