package xyz.rebasing.iped.plugin.tools;

/**
 * Holds the parsed output of a pdfid.py scan for a single PDF file.
 * Field names mirror the tokens reported by PDFiD.
 */
public class PDFiDResult {

    private String filePath;
    private String pdfHeader;

    // Structural counts
    private int obj;
    private int endobj;
    private int stream;
    private int endstream;
    private int xref;
    private int trailer;
    private int startxref;

    // Page & encryption
    private int pageCount;
    private int encrypt;

    // Object streams
    private int objStm;

    // JavaScript / actions
    private int js;
    private int javaScript;
    private int aa;
    private int openAction;

    // Forms & media
    private int acroForm;
    private int jbig2Decode;
    private int richMedia;

    // Dangerous features
    private int launch;
    private int embeddedFile;
    private int xfa;
    private int uri;

    // Colour space overflow
    private int colorsOver2pow24;

    // Security handler type (inside the /Encrypt dictionary)
    private int standardSecurityHandler; // /Standard  → password-based encryption
    private int pubSecSecurityHandler;   // /PubSec    → certificate-based encryption

    // -------------------------------------------------------------------------
    // Convenience helpers
    // -------------------------------------------------------------------------

    /** Returns true if any JavaScript-related counter is greater than zero. */
    public boolean hasJavaScript() {
        return js > 0 || javaScript > 0;
    }

    /** Returns true if any auto-action counter is greater than zero. */
    public boolean hasAutoAction() {
        return aa > 0 || openAction > 0;
    }

    /** Returns true if the PDF carries any embedded file. */
    public boolean hasEmbeddedFile() {
        return embeddedFile > 0;
    }

    /** Returns true if the document is marked as encrypted. */
    public boolean isEncrypted() {
        return encrypt > 0;
    }

    /**
     * Returns true if the PDF is protected by a <em>user or owner password</em>.
     *
     * <p>A password-protected PDF uses the Standard Security Handler
     * ({@code /Filter /Standard} inside the encryption dictionary).
     * This is distinct from certificate-based encryption ({@code /PubSec})
     * which does not require a password to open.
     *
     * <p>Both conditions must hold:
     * <ol>
     *   <li>An {@code /Encrypt} dictionary is present in the document.</li>
     *   <li>The encryption dictionary declares {@code /Standard} as its filter.</li>
     * </ol>
     */
    public boolean isPasswordProtected() {
        return encrypt > 0 && standardSecurityHandler > 0;
    }

    /**
     * Returns true if the PDF is encrypted with a certificate (public-key)
     * rather than a password.  Certificate-encrypted PDFs carry
     * {@code /Filter /PubSec} in the encryption dictionary.
     */
    public boolean isCertificateEncrypted() {
        return encrypt > 0 && pubSecSecurityHandler > 0;
    }

    // -------------------------------------------------------------------------
    // Getters & setters
    // -------------------------------------------------------------------------

    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }

    public String getPdfHeader() { return pdfHeader; }
    public void setPdfHeader(String pdfHeader) { this.pdfHeader = pdfHeader; }

    public int getObj() { return obj; }
    public void setObj(int obj) { this.obj = obj; }

    public int getEndobj() { return endobj; }
    public void setEndobj(int endobj) { this.endobj = endobj; }

    public int getStream() { return stream; }
    public void setStream(int stream) { this.stream = stream; }

    public int getEndstream() { return endstream; }
    public void setEndstream(int endstream) { this.endstream = endstream; }

    public int getXref() { return xref; }
    public void setXref(int xref) { this.xref = xref; }

    public int getTrailer() { return trailer; }
    public void setTrailer(int trailer) { this.trailer = trailer; }

    public int getStartxref() { return startxref; }
    public void setStartxref(int startxref) { this.startxref = startxref; }

    public int getPageCount() { return pageCount; }
    public void setPageCount(int pageCount) { this.pageCount = pageCount; }

    public int getEncrypt() { return encrypt; }
    public void setEncrypt(int encrypt) { this.encrypt = encrypt; }

    public int getObjStm() { return objStm; }
    public void setObjStm(int objStm) { this.objStm = objStm; }

    public int getJs() { return js; }
    public void setJs(int js) { this.js = js; }

    public int getJavaScript() { return javaScript; }
    public void setJavaScript(int javaScript) { this.javaScript = javaScript; }

    public int getAa() { return aa; }
    public void setAa(int aa) { this.aa = aa; }

    public int getOpenAction() { return openAction; }
    public void setOpenAction(int openAction) { this.openAction = openAction; }

    public int getAcroForm() { return acroForm; }
    public void setAcroForm(int acroForm) { this.acroForm = acroForm; }

    public int getJbig2Decode() { return jbig2Decode; }
    public void setJbig2Decode(int jbig2Decode) { this.jbig2Decode = jbig2Decode; }

    public int getRichMedia() { return richMedia; }
    public void setRichMedia(int richMedia) { this.richMedia = richMedia; }

    public int getLaunch() { return launch; }
    public void setLaunch(int launch) { this.launch = launch; }

    public int getEmbeddedFile() { return embeddedFile; }
    public void setEmbeddedFile(int embeddedFile) { this.embeddedFile = embeddedFile; }

    public int getXfa() { return xfa; }
    public void setXfa(int xfa) { this.xfa = xfa; }

    public int getUri() { return uri; }
    public void setUri(int uri) { this.uri = uri; }

    public int getColorsOver2pow24() { return colorsOver2pow24; }
    public void setColorsOver2pow24(int colorsOver2pow24) { this.colorsOver2pow24 = colorsOver2pow24; }

    public int getStandardSecurityHandler() { return standardSecurityHandler; }
    public void setStandardSecurityHandler(int standardSecurityHandler) { this.standardSecurityHandler = standardSecurityHandler; }

    public int getPubSecSecurityHandler() { return pubSecSecurityHandler; }
    public void setPubSecSecurityHandler(int pubSecSecurityHandler) { this.pubSecSecurityHandler = pubSecSecurityHandler; }

    @Override
    public String toString() {
        return "PDFiDResult{" +
                "filePath='" + filePath + '\'' +
                ", pdfHeader='" + pdfHeader + '\'' +
                ", obj=" + obj +
                ", endobj=" + endobj +
                ", stream=" + stream +
                ", endstream=" + endstream +
                ", xref=" + xref +
                ", trailer=" + trailer +
                ", startxref=" + startxref +
                ", pageCount=" + pageCount +
                ", encrypt=" + encrypt +
                ", objStm=" + objStm +
                ", js=" + js +
                ", javaScript=" + javaScript +
                ", aa=" + aa +
                ", openAction=" + openAction +
                ", acroForm=" + acroForm +
                ", jbig2Decode=" + jbig2Decode +
                ", richMedia=" + richMedia +
                ", launch=" + launch +
                ", embeddedFile=" + embeddedFile +
                ", xfa=" + xfa +
                ", uri=" + uri +
                ", colorsOver2pow24=" + colorsOver2pow24 +
                ", standardSecurityHandler=" + standardSecurityHandler +
                ", pubSecSecurityHandler=" + pubSecSecurityHandler +
                '}';
    }
}
