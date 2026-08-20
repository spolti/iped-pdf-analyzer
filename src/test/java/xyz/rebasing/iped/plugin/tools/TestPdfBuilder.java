package xyz.rebasing.iped.plugin.tools;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Builds minimal but structurally valid hand-crafted PDFs for unit tests.
 *
 * <p>The generated files intentionally avoid third-party PDF libraries so the
 * test module stays dependency-free. The binary output closely follows the
 * cross-reference table layout required by the PDF 1.x spec and is recognised
 * by pdfid-compatible scanners.
 */
public class TestPdfBuilder {

    private final ByteArrayOutputStream body = new ByteArrayOutputStream();
    private final StringBuilder extraNames = new StringBuilder();

    // byte offsets of each object — used to build the xref table
    private final java.util.List<Integer> objOffsets = new java.util.ArrayList<>();

    private TestPdfBuilder() {}

    public static TestPdfBuilder create() {
        return new TestPdfBuilder();
    }

    /** Appends a raw PDF name token (e.g. "/JavaScript") inside the page content stream. */
    public TestPdfBuilder withName(String name) {
        extraNames.append(name).append(" ");
        return this;
    }

    /** Convenience — adds both /JS and /JavaScript. */
    public TestPdfBuilder withJavaScript() {
        return withName("/JS").withName("/JavaScript");
    }

    public TestPdfBuilder withLaunch()        { return withName("/Launch"); }
    public TestPdfBuilder withOpenAction()    { return withName("/OpenAction"); }
    public TestPdfBuilder withAA()            { return withName("/AA"); }
    public TestPdfBuilder withEmbeddedFile()  { return withName("/EmbeddedFile"); }
    public TestPdfBuilder withEncrypt()       { return withName("/Encrypt"); }
    public TestPdfBuilder withRichMedia()     { return withName("/RichMedia"); }
    public TestPdfBuilder withJBIG2Decode()   { return withName("/JBIG2Decode"); }
    public TestPdfBuilder withXFA()           { return withName("/XFA"); }
    public TestPdfBuilder withURI()           { return withName("/URI"); }
    public TestPdfBuilder withObjStm()        { return withName("/ObjStm"); }
    public TestPdfBuilder withStandard()      { return withName("/Standard"); }
    public TestPdfBuilder withPubSec()        { return withName("/PubSec"); }

    public byte[] build() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // Header
        write(out, "%PDF-1.4\n");

        // Object 1: Catalog
        objOffsets.add(out.size());
        write(out, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        // Object 2: Pages
        objOffsets.add(out.size());
        write(out, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

        // Object 3: Page
        objOffsets.add(out.size());
        write(out, "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n");

        // Object 4: content stream carrying the extra tokens
        String streamContent = extraNames.toString();
        objOffsets.add(out.size());
        write(out, "4 0 obj\n<< /Length " + streamContent.length() + " >>\nstream\n");
        write(out, streamContent);
        write(out, "\nendstream\nendobj\n");

        // xref table
        int xrefOffset = out.size();
        write(out, "xref\n");
        write(out, "0 " + (objOffsets.size() + 1) + "\n");
        write(out, "0000000000 65535 f \n");
        for (int offset : objOffsets) {
            write(out, String.format("%010d 00000 n \n", offset));
        }

        // trailer
        write(out, "trailer\n<< /Size " + (objOffsets.size() + 1) + " /Root 1 0 R >>\n");
        write(out, "startxref\n" + xrefOffset + "\n%%EOF\n");

        return out.toByteArray();
    }

    private static void write(ByteArrayOutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.US_ASCII));
    }
}
