import javax.xml.parsers.DocumentBuilderFactory;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class XxeAndRedirectTest {
    private DocumentBuilderFactory createFactory() {
        return DocumentBuilderFactory.newInstance();
    }

    public void unsafeXxeCrossFunction() throws Exception {
        DocumentBuilderFactory dbf = createFactory();
        // ruleid: H-JAVA-008
        dbf.newDocumentBuilder();
    }

    public void safeXxeHardened() throws Exception {
        DocumentBuilderFactory dbf = createFactory();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: H-JAVA-008
        dbf.newDocumentBuilder();
    }

    public void unsafeRedirect(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String next = req.getParameter("next");
        // ruleid: H-JAVA-009
        resp.sendRedirect(next);
    }
}
