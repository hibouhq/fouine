import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.naming.directory.SearchControls;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

public class SecurityHoldout {
    public int weakRng() {
        return new Random().nextInt();
    }

    public static class PermissiveTm implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] c, String t) {}
        public void checkServerTrusted(X509Certificate[] c, String t) {}
        public X509Certificate[] getAcceptedIssuers() { return null; }
    }

    public SearchControls unsafeLdap() {
        SearchControls sc = new SearchControls();
        sc.setReturningObjFlag(true);
        return sc;
    }

    public byte[] staticIvGcm(byte[] key, byte[] pt) throws Exception {
        GCMParameterSpec spec = new GCMParameterSpec(128, "fixed-iv-12b".getBytes());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), spec);
        return cipher.doFinal(pt);
    }
}
