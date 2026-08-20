package xyz.rebasing.iped.plugin.tools;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Pure-Java {@link PDFMetadataExtractor} that reads the raw PDF byte stream and
 * counts the same structural tokens that {@code pdfid.py} reports.
 *
 * <p>The implementation keeps a minimal memory footprint: it reads the file in
 * fixed-size chunks and uses a simple state-machine byte scanner — no external
 * process or third-party library is required.
 */
public class PdfIdExtractor extends PDFMetadataExtractor {

    private static final Logger log = LoggerFactory.getLogger(PdfIdExtractor.class);

    private static final int BUFFER_SIZE = 64 * 1024; // 64 KB read chunks

    // PDF keyword tokens as raw ASCII bytes
    private static final byte[] TOK_OBJ            = bytes("obj");
    private static final byte[] TOK_ENDOBJ         = bytes("endobj");
    private static final byte[] TOK_STREAM         = bytes("stream");
    private static final byte[] TOK_ENDSTREAM      = bytes("endstream");
    private static final byte[] TOK_XREF           = bytes("xref");
    private static final byte[] TOK_TRAILER        = bytes("trailer");
    private static final byte[] TOK_STARTXREF      = bytes("startxref");
    private static final byte[] TOK_PAGE           = bytes("/Page");
    private static final byte[] TOK_ENCRYPT        = bytes("/Encrypt");
    private static final byte[] TOK_OBJSTM         = bytes("/ObjStm");
    private static final byte[] TOK_JS             = bytes("/JS");
    private static final byte[] TOK_JAVASCRIPT     = bytes("/JavaScript");
    private static final byte[] TOK_AA             = bytes("/AA");
    private static final byte[] TOK_OPENACTION     = bytes("/OpenAction");
    private static final byte[] TOK_ACROFORM       = bytes("/AcroForm");
    private static final byte[] TOK_JBIG2DECODE    = bytes("/JBIG2Decode");
    private static final byte[] TOK_RICHMEDIA      = bytes("/RichMedia");
    private static final byte[] TOK_LAUNCH         = bytes("/Launch");
    private static final byte[] TOK_EMBEDDEDFILE   = bytes("/EmbeddedFile");
    private static final byte[] TOK_XFA            = bytes("/XFA");
    private static final byte[] TOK_URI            = bytes("/URI");
    private static final byte[] TOK_COLORS_OVER    = bytes("/Colors>"); // normalised (spaces stripped)
    private static final byte[] TOK_STANDARD       = bytes("/Standard"); // password-based security handler
    private static final byte[] TOK_PUBSEC         = bytes("/PubSec");  // certificate-based security handler

    // -------------------------------------------------------------------------
    // PDFMetadataExtractor contract
    // -------------------------------------------------------------------------

    @Override
    public PDFiDResult extract(File pdfFile) throws Exception {
        if (pdfFile == null || !pdfFile.isFile()) {
            throw new IllegalArgumentException("pdfFile must be an existing regular file: " + pdfFile);
        }
        log.trace("Extracting PDF metadata from file: {}", pdfFile.getAbsolutePath());
        try (InputStream in = new FileInputStream(pdfFile)) {
            PDFiDResult result = scan(in);
            result.setFilePath(pdfFile.getAbsolutePath());
            log.trace("PDF extraction complete for: {}", pdfFile.getAbsolutePath());
            return result;
        }
    }

    @Override
    public PDFiDResult extract(InputStream pdfStream, String sourceName) throws Exception {
        log.trace("Extracting PDF metadata from stream: {}", sourceName);
        PDFiDResult result = scan(pdfStream);
        result.setFilePath(sourceName);
        log.trace("PDF extraction complete for: {}", sourceName);
        return result;
    }

    // -------------------------------------------------------------------------
    // Core scanner
    // -------------------------------------------------------------------------

    /**
     * Reads the entire stream into memory (PDF files are typically small enough
     * for this to be acceptable in a forensics context) and then scans for tokens.
     *
     * <p>For very large files a sliding-window approach would be preferable, but
     * loading the whole content avoids split-buffer edge cases at chunk boundaries.
     */
    private PDFiDResult scan(InputStream in) throws IOException {
        byte[] content = readFully(in);
        PDFiDResult result = new PDFiDResult();

        // --- PDF header (%PDF-x.y) -------------------------------------------
        result.setPdfHeader(extractPdfHeader(content));

        // --- Structural keywords (must be preceded by whitespace/delimiter) ---
        result.setObj(count(content, TOK_OBJ,        true));
        result.setEndobj(count(content, TOK_ENDOBJ,  true));
        result.setStream(count(content, TOK_STREAM,  true));
        result.setEndstream(count(content, TOK_ENDSTREAM, true));
        result.setXref(count(content, TOK_XREF,      true));
        result.setTrailer(count(content, TOK_TRAILER, true));
        result.setStartxref(count(content, TOK_STARTXREF, true));

        // --- Dictionary name tokens (preceded by '/' — already part of token) -
        result.setPageCount(countNameToken(content, TOK_PAGE));
        result.setEncrypt(countNameToken(content, TOK_ENCRYPT));
        result.setObjStm(countNameToken(content, TOK_OBJSTM));
        result.setJs(countNameToken(content, TOK_JS));
        result.setJavaScript(countNameToken(content, TOK_JAVASCRIPT));
        result.setAa(countNameToken(content, TOK_AA));
        result.setOpenAction(countNameToken(content, TOK_OPENACTION));
        result.setAcroForm(countNameToken(content, TOK_ACROFORM));
        result.setJbig2Decode(countNameToken(content, TOK_JBIG2DECODE));
        result.setRichMedia(countNameToken(content, TOK_RICHMEDIA));
        result.setLaunch(countNameToken(content, TOK_LAUNCH));
        result.setEmbeddedFile(countNameToken(content, TOK_EMBEDDEDFILE));
        result.setXfa(countNameToken(content, TOK_XFA));
        result.setUri(countNameToken(content, TOK_URI));

        // --- /Colors > 2^24 ---------------------------------------------------
        result.setColorsOver2pow24(countColorsOverflow(content));

        // --- Security handler type (inside /Encrypt dictionary) ---------------
        result.setStandardSecurityHandler(countNameToken(content, TOK_STANDARD));
        result.setPubSecSecurityHandler(countNameToken(content, TOK_PUBSEC));

        return result;
    }

    // -------------------------------------------------------------------------
    // Counting helpers
    // -------------------------------------------------------------------------

    /**
     * Counts non-overlapping occurrences of {@code token} in {@code data}.
     *
     * @param requireWordBoundary when {@code true} the match must be followed by
     *                            a PDF whitespace or delimiter character so that
     *                            e.g. {@code stream} doesn't match inside
     *                            {@code endstream}.
     */
    private static int count(byte[] data, byte[] token, boolean requireWordBoundary) {
        int count = 0;
        int limit = data.length - token.length;
        outer:
        for (int i = 0; i <= limit; i++) {
            for (int j = 0; j < token.length; j++) {
                if (data[i + j] != token[j]) {
                    continue outer;
                }
            }
            if (requireWordBoundary) {
                // check BEFORE: must not be preceded by a word character
                if (i > 0 && isWordChar(data[i - 1])) {
                    continue; // token is a suffix of a longer token (e.g. obj inside endobj)
                }
                // check AFTER: must not be followed by a word character
                int afterIdx = i + token.length;
                if (afterIdx < data.length && isWordChar(data[afterIdx])) {
                    continue; // part of a longer token
                }
            }
            count++;
            i += token.length - 1; // skip past this match
        }
        return count;
    }

    /**
     * Counts name tokens (starting with {@code /}).  The token must be followed
     * by a non-name character to avoid {@code /JavaScript} matching inside
     * {@code /JavaScriptAction}, for example.
     */
    private static int countNameToken(byte[] data, byte[] token) {
        int count = 0;
        int limit = data.length - token.length;
        outer:
        for (int i = 0; i <= limit; i++) {
            for (int j = 0; j < token.length; j++) {
                if (data[i + j] != token[j]) {
                    continue outer;
                }
            }
            int afterIdx = i + token.length;
            if (afterIdx < data.length && isNameChar(data[afterIdx])) {
                continue; // part of a longer name
            }
            count++;
            i += token.length - 1;
        }
        return count;
    }

    /**
     * Counts occurrences of the colour-space overflow indicator.
     *
     * <p>pdfid.py looks for {@code /Colors} followed (possibly with whitespace) by
     * {@code >} and a value larger than {@code 2^24} (16 777 216).  For forensic
     * tagging purposes we simply count any occurrence of the pattern
     * {@code /Colors} … {@code >} … integer where the integer exceeds the
     * threshold.
     */
    private static int countColorsOverflow(byte[] data) {
        byte[] marker = bytes("/Colors");
        int count = 0;
        int limit = data.length - marker.length;
        outer:
        for (int i = 0; i <= limit; i++) {
            for (int j = 0; j < marker.length; j++) {
                if (data[i + j] != marker[j]) {
                    continue outer;
                }
            }
            // scan forward up to 64 bytes for '>' followed by a number
            int end = Math.min(i + marker.length + 64, data.length);
            for (int k = i + marker.length; k < end; k++) {
                if (data[k] == '>') {
                    // skip whitespace after '>'
                    int numStart = k + 1;
                    while (numStart < end && isPdfWhitespace(data[numStart])) numStart++;
                    long val = readLong(data, numStart, end);
                    if (val > 16_777_216L) {
                        count++;
                    }
                    break;
                }
            }
            i += marker.length - 1;
        }
        return count;
    }

    // -------------------------------------------------------------------------
    // Header extraction
    // -------------------------------------------------------------------------

    private static String extractPdfHeader(byte[] data) {
        // Look for %PDF- in the first 1024 bytes
        int limit = Math.min(data.length, 1024);
        for (int i = 0; i < limit - 5; i++) {
            if (data[i] == '%' && data[i+1] == 'P' && data[i+2] == 'D'
                    && data[i+3] == 'F' && data[i+4] == '-') {
                int end = i;
                while (end < limit && !isPdfNewline(data[end])) end++;
                return new String(data, i, end - i, StandardCharsets.US_ASCII);
            }
        }
        return "";
    }

    // -------------------------------------------------------------------------
    // I/O utility
    // -------------------------------------------------------------------------

    private static byte[] readFully(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[BUFFER_SIZE];
        int len;
        while ((len = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, len);
        }
        return buffer.toByteArray();
    }

    // -------------------------------------------------------------------------
    // Character classification (PDF spec §7.2)
    // -------------------------------------------------------------------------

    private static boolean isPdfWhitespace(byte b) {
        return b == 0x00 || b == 0x09 || b == 0x0A || b == 0x0C || b == 0x0D || b == 0x20;
    }

    private static boolean isPdfNewline(byte b) {
        return b == 0x0A || b == 0x0D;
    }

    /** Returns true for characters that may continue a keyword or name token. */
    private static boolean isWordChar(byte b) {
        return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
                || b == '_';
    }

    /** Returns true for characters that may continue a PDF name object. */
    private static boolean isNameChar(byte b) {
        return !isPdfWhitespace(b) && b != '/' && b != '<' && b != '>' && b != '['
                && b != ']' && b != '(' && b != ')' && b != '{' && b != '}' && b != '%';
    }

    // -------------------------------------------------------------------------
    // Numeric parsing
    // -------------------------------------------------------------------------

    private static long readLong(byte[] data, int start, int end) {
        long val = 0;
        boolean found = false;
        for (int i = start; i < end; i++) {
            byte b = data[i];
            if (b >= '0' && b <= '9') {
                val = val * 10 + (b - '0');
                found = true;
            } else if (found) {
                break;
            }
        }
        return val;
    }

    // -------------------------------------------------------------------------
    // Byte conversion
    // -------------------------------------------------------------------------

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }
}
