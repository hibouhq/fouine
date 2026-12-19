package demo.shadow;

import java.security.SecureRandom;

class Random {
    int nextInt() { return 4; }
}

public class ImportAndReflectionProtected {
    public Object run() throws Exception {
        int a = new Random().nextInt();
        int b = new SecureRandom().nextInt();
        return a + b > 0 ? Class.forName("java.lang.String") : null;
    }
}
