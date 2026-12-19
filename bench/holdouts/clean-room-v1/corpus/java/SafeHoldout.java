import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.naming.directory.SearchControls;

public class SafeHoldout {
    public int strongRng() {
        return new SecureRandom().nextInt();
    }

    public SearchControls safeLdap() {
        SearchControls sc = new SearchControls();
        sc.setReturningObjFlag(false);
        return sc;
    }

    public byte[] randomIvGcm(byte[] key, byte[] pt) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), spec);
        return cipher.doFinal(pt);
    }
}
