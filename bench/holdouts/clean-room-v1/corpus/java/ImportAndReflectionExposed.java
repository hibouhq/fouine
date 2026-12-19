import java.util.*;
import static java.lang.Math.random;

public class ImportAndReflectionExposed {
    public Object run(String className) throws Exception {
        double a = random();
        int b = new Random().nextInt();
        return a + b > 0 ? Class.forName(className) : null;
    }
}
