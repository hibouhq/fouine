import java.io.File;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class ZipAndXmlProtected {
    void extract(File dest, XMLInputFactory xif, DocumentBuilderFactory dbf) throws Exception {
        File target = new File(dest, "fixed.txt");
        xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        dbf.setExpandEntityReferences(false);
        target.getPath();
    }
}
