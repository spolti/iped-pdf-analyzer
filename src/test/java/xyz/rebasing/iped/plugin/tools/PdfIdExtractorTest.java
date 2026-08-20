package xyz.rebasing.iped.plugin.tools;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.URL;

import static org.junit.Assert.*;

/**
 * Unit tests for {@link PdfIdExtractor}.
 *
 * <p>Each test builds a minimal in-memory PDF using {@link TestPdfBuilder} and
 * then asserts that the extractor counts the expected tokens. A static PDF file
 * (placed under {@code src/test/resources/pdfs/clean.pdf}) is also used to
 * verify extraction from a {@link File} path.
 */
public class PdfIdExtractorTest {

    private final PdfIdExtractor extractor = new PdfIdExtractor();

    // -------------------------------------------------------------------------
    // 1. Clean / benign PDF (from disk resource)
    // -------------------------------------------------------------------------

    @Test
    public void testCleanPdf_fromFile() throws Exception {
        File pdf = resourceFile("pdfs/clean.pdf");

        PDFiDResult result = extractor.extract(pdf);

        assertNotNull(result.getPdfHeader());
        assertTrue("Header should start with %PDF-", result.getPdfHeader().startsWith("%PDF-"));
        assertEquals("clean PDF should have no JavaScript", 0, result.getJs());
        assertEquals("clean PDF should have no /JavaScript", 0, result.getJavaScript());
        assertEquals("clean PDF should have no /Launch", 0, result.getLaunch());
        assertFalse(result.hasJavaScript());
        assertFalse(result.hasAutoAction());
        assertFalse(result.hasEmbeddedFile());
    }

    // -------------------------------------------------------------------------
    // 2. JavaScript tokens
    // -------------------------------------------------------------------------

    @Test
    public void testJavaScriptDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withJavaScript().build();

        PDFiDResult result = extractFromBytes(pdf, "js-test.pdf");

        assertTrue("should detect /JS or /JavaScript", result.hasJavaScript());
        assertEquals(1, result.getJs());
        assertEquals(1, result.getJavaScript());
    }

    // -------------------------------------------------------------------------
    // 3. Auto-action tokens
    // -------------------------------------------------------------------------

    @Test
    public void testOpenActionDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withOpenAction().build();

        PDFiDResult result = extractFromBytes(pdf, "openaction-test.pdf");

        assertTrue(result.hasAutoAction());
        assertEquals(1, result.getOpenAction());
        assertEquals(0, result.getAa());
    }

    @Test
    public void testAADetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withAA().build();

        PDFiDResult result = extractFromBytes(pdf, "aa-test.pdf");

        assertTrue(result.hasAutoAction());
        assertEquals(1, result.getAa());
    }

    // -------------------------------------------------------------------------
    // 4. Launch action
    // -------------------------------------------------------------------------

    @Test
    public void testLaunchDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withLaunch().build();

        PDFiDResult result = extractFromBytes(pdf, "launch-test.pdf");

        assertEquals(1, result.getLaunch());
    }

    // -------------------------------------------------------------------------
    // 5. Embedded file
    // -------------------------------------------------------------------------

    @Test
    public void testEmbeddedFileDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withEmbeddedFile().build();

        PDFiDResult result = extractFromBytes(pdf, "embedded-test.pdf");

        assertTrue(result.hasEmbeddedFile());
        assertEquals(1, result.getEmbeddedFile());
    }

    // -------------------------------------------------------------------------
    // 6. Encryption flag
    // -------------------------------------------------------------------------

    @Test
    public void testEncryptDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withEncrypt().build();

        PDFiDResult result = extractFromBytes(pdf, "encrypt-test.pdf");

        assertTrue(result.isEncrypted());
        assertEquals(1, result.getEncrypt());
    }

    // -------------------------------------------------------------------------
    // 7. JBIG2Decode
    // -------------------------------------------------------------------------

    @Test
    public void testJBIG2DecodeDetection() throws Exception {
        byte[] pdf = TestPdfBuilder.create().withJBIG2Decode().build();

        PDFiDResult result = extractFromBytes(pdf, "jbig2-test.pdf");

        assertEquals(1, result.getJbig2Decode());
    }

    // -------------------------------------------------------------------------
    // 8. Multiple suspicious tokens combined
    // -------------------------------------------------------------------------

    @Test
    public void testMultipleSuspiciousTokens() throws Exception {
        byte[] pdf = TestPdfBuilder.create()
                .withJavaScript()
                .withLaunch()
                .withOpenAction()
                .withEmbeddedFile()
                .build();

        PDFiDResult result = extractFromBytes(pdf, "multi-suspicious.pdf");

        assertTrue(result.hasJavaScript());
        assertTrue(result.hasAutoAction());
        assertTrue(result.hasEmbeddedFile());
        assertEquals(1, result.getLaunch());
    }

    // -------------------------------------------------------------------------
    // 9. Structural token counts
    // -------------------------------------------------------------------------

    @Test
    public void testStructuralCounts() throws Exception {
        byte[] pdf = TestPdfBuilder.create().build();

        PDFiDResult result = extractFromBytes(pdf, "structural.pdf");

        // Builder creates 4 objects
        assertEquals("obj count", 4, result.getObj());
        assertEquals("endobj count", 4, result.getEndobj());
        assertEquals(result.getObj(), result.getEndobj());

        assertEquals("stream count", 1, result.getStream());
        assertEquals("endstream count", 1, result.getEndstream());

        assertEquals("xref count", 1, result.getXref());
        assertEquals("trailer count", 1, result.getTrailer());
        assertEquals("startxref count", 1, result.getStartxref());
    }

    // -------------------------------------------------------------------------
    // 10. PDF header
    // -------------------------------------------------------------------------

    @Test
    public void testPdfHeaderExtracted() throws Exception {
        byte[] pdf = TestPdfBuilder.create().build();

        PDFiDResult result = extractFromBytes(pdf, "header.pdf");

        assertEquals("%PDF-1.4", result.getPdfHeader());
    }

    // -------------------------------------------------------------------------
    // 11. InputStream overload uses sourceName
    // -------------------------------------------------------------------------

    @Test
    public void testSourceNameIsPreserved() throws Exception {
        byte[] pdf = TestPdfBuilder.create().build();

        PDFiDResult result = extractFromBytes(pdf, "my-evidence.pdf");

        assertEquals("my-evidence.pdf", result.getFilePath());
    }

    // -------------------------------------------------------------------------
    // 12. Password-protected PDF (/Encrypt + /Standard)
    // -------------------------------------------------------------------------

    @Test
    public void testPasswordProtected() throws Exception {
        byte[] pdf = TestPdfBuilder.create()
                .withEncrypt()
                .withStandard()
                .build();

        PDFiDResult result = extractFromBytes(pdf, "password-protected.pdf");

        assertTrue(result.isEncrypted());
        assertTrue("should be detected as password-protected", result.isPasswordProtected());
        assertFalse(result.isCertificateEncrypted());
        assertEquals(1, result.getStandardSecurityHandler());
        assertEquals(0, result.getPubSecSecurityHandler());
    }

    // -------------------------------------------------------------------------
    // 13. Certificate-encrypted PDF (/Encrypt + /PubSec)
    // -------------------------------------------------------------------------

    @Test
    public void testCertificateEncrypted() throws Exception {
        byte[] pdf = TestPdfBuilder.create()
                .withEncrypt()
                .withPubSec()
                .build();

        PDFiDResult result = extractFromBytes(pdf, "cert-encrypted.pdf");

        assertTrue(result.isEncrypted());
        assertFalse("certificate-encrypted should NOT be password-protected", result.isPasswordProtected());
        assertTrue(result.isCertificateEncrypted());
        assertEquals(0, result.getStandardSecurityHandler());
        assertEquals(1, result.getPubSecSecurityHandler());
    }

    // -------------------------------------------------------------------------
    // 14. Encrypted but no handler token → not password-protected
    // -------------------------------------------------------------------------

    @Test
    public void testEncryptedWithoutHandler_isNotPasswordProtected() throws Exception {
        byte[] pdf = TestPdfBuilder.create()
                .withEncrypt()
                .build();

        PDFiDResult result = extractFromBytes(pdf, "encrypt-only.pdf");

        assertTrue(result.isEncrypted());
        assertFalse(result.isPasswordProtected());
        assertFalse(result.isCertificateEncrypted());
    }

    private PDFiDResult extractFromBytes(byte[] pdf, String name) throws Exception {
        try (InputStream in = new ByteArrayInputStream(pdf)) {
            return extractor.extract(in, name);
        }
    }

    private File resourceFile(String path) throws Exception {
        URL url = getClass().getClassLoader().getResource(path);
        assertNotNull("Test resource not found: " + path, url);
        return new File(url.toURI());
    }
}
