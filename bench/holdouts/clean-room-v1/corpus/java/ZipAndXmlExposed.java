import java.io.File;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class ZipAndXmlExposed {
    void extract(ZipInputStream zis, File dest, XMLInputFactory xif, DocumentBuilderFactory dbf) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        File target = new File(dest, entry.getName());
        xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true);
        dbf.setExpandEntityReferences(true);
        target.getPath();
    }
}
