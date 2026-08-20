package xyz.rebasing.iped.plugin;

import java.io.BufferedInputStream;
import java.util.ArrayList;
import java.util.List;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import iped.configuration.Configurable;
import iped.data.IItem;
import iped.engine.config.ConfigurationManager;
import iped.engine.task.AbstractTask;
import xyz.rebasing.iped.plugin.tools.PDFiDResult;
import xyz.rebasing.iped.plugin.tools.PdfIdExtractor;

public class SuspiciousPDFAnalyzerTask extends AbstractTask {

    private static final Logger log = LoggerFactory.getLogger(SuspiciousPDFAnalyzerTask.class);

    private final PdfIdExtractor extractor = new PdfIdExtractor();

    @Override
    public List<Configurable<?>> getConfigurables() {
        return new ArrayList<>();
    }

    @Override
    public void init(ConfigurationManager configurationManager) throws Exception {
        log.info("PDF Analyzer plugin initialized");
    }

    @Override
    protected void process(IItem evidence) throws Exception {
        MediaType mediaType = evidence.getMediaType();
        if (mediaType == null || !"application/pdf".equals(mediaType.toString())) {
            return;
        }

        log.debug("Analyzing PDF: {}", evidence.getName());
        List<String> findings = new ArrayList<>();

        // 1. Inspect Tika metadata (creator tool, encryption flag)
        Metadata metadata = evidence.getMetadata();
        if (metadata != null) {
            String creatorTool = metadata.get("pdf:docinfo:creator_tool");
            if (creatorTool != null && creatorTool.toLowerCase().contains("evil-creator")) {
                findings.add("Suspicious Creator Tool: " + creatorTool);
                log.warn("Suspicious creator tool detected in {}: {}", evidence.getName(), creatorTool);
            }
        }

        // 2. Deep-scan the raw PDF stream with PdfIdExtractor
        try (BufferedInputStream bis = evidence.getBufferedInputStream()) {
            if (bis != null) {
                PDFiDResult result = extractor.extract(bis, evidence.getName());
                log.trace("PDF token counts - obj: {}, stream: {}, encrypt: {}, js: {}, launch: {}",
                        result.getObj(), result.getStream(), result.getEncrypt(), result.getJs(), result.getLaunch());

                // Store all token counts as extra attributes for search/indexing
                evidence.setExtraAttribute("pdfid_header",         result.getPdfHeader());
                evidence.setExtraAttribute("pdfid_obj",            result.getObj());
                evidence.setExtraAttribute("pdfid_endobj",         result.getEndobj());
                evidence.setExtraAttribute("pdfid_stream",         result.getStream());
                evidence.setExtraAttribute("pdfid_endstream",      result.getEndstream());
                evidence.setExtraAttribute("pdfid_xref",           result.getXref());
                evidence.setExtraAttribute("pdfid_trailer",        result.getTrailer());
                evidence.setExtraAttribute("pdfid_startxref",      result.getStartxref());
                evidence.setExtraAttribute("pdfid_page",           result.getPageCount());
                evidence.setExtraAttribute("pdfid_encrypt",        result.getEncrypt());
                evidence.setExtraAttribute("pdfid_objstm",         result.getObjStm());
                evidence.setExtraAttribute("pdfid_js",             result.getJs());
                evidence.setExtraAttribute("pdfid_javascript",     result.getJavaScript());
                evidence.setExtraAttribute("pdfid_aa",             result.getAa());
                evidence.setExtraAttribute("pdfid_openaction",     result.getOpenAction());
                evidence.setExtraAttribute("pdfid_acroform",       result.getAcroForm());
                evidence.setExtraAttribute("pdfid_jbig2decode",    result.getJbig2Decode());
                evidence.setExtraAttribute("pdfid_richmedia",      result.getRichMedia());
                evidence.setExtraAttribute("pdfid_launch",         result.getLaunch());
                evidence.setExtraAttribute("pdfid_embeddedfile",   result.getEmbeddedFile());
                evidence.setExtraAttribute("pdfid_xfa",            result.getXfa());
                evidence.setExtraAttribute("pdfid_uri",            result.getUri());
                evidence.setExtraAttribute("pdfid_colors_over",    result.getColorsOver2pow24());

                // --- Suspicious indicators ---

                if (result.getPdfHeader() == null || result.getPdfHeader().isEmpty()) {
                    findings.add("Missing or malformed PDF header");
                    log.warn("Missing/malformed PDF header in: {}", evidence.getName());
                }

                if (result.isEncrypted()) {
                    findings.add("PDF is encrypted/password-protected");
                    log.warn("Encrypted PDF found: {}", evidence.getName());
                }

                if (result.hasJavaScript()) {
                    findings.add("JavaScript detected (/JS=" + result.getJs()
                            + ", /JavaScript=" + result.getJavaScript() + ")");
                    log.warn("JavaScript detected in {}: /JS={}, /JavaScript={}", evidence.getName(), result.getJs(), result.getJavaScript());
                }

                if (result.hasAutoAction()) {
                    findings.add("Auto-action detected (/AA=" + result.getAa()
                            + ", /OpenAction=" + result.getOpenAction() + ")");
                    log.warn("Auto-action detected in {}: /AA={}, /OpenAction={}", evidence.getName(), result.getAa(), result.getOpenAction());
                }

                if (result.getLaunch() > 0) {
                    findings.add("Launch action detected (/Launch=" + result.getLaunch() + ")");
                    log.warn("Launch action detected in {}: /Launch={}", evidence.getName(), result.getLaunch());
                }

                if (result.hasEmbeddedFile()) {
                    findings.add("Embedded file detected (/EmbeddedFile=" + result.getEmbeddedFile() + ")");
                    log.warn("Embedded file detected in {}: /EmbeddedFile={}", evidence.getName(), result.getEmbeddedFile());
                }

                if (result.getJbig2Decode() > 0) {
                    findings.add("JBIG2Decode filter detected — possible exploit (/JBIG2Decode="
                            + result.getJbig2Decode() + ")");
                    log.error("JBIG2Decode exploit filter detected in {}: /JBIG2Decode={}", evidence.getName(), result.getJbig2Decode());
                }

                if (result.getRichMedia() > 0) {
                    findings.add("RichMedia detected (/RichMedia=" + result.getRichMedia() + ")");
                    log.warn("RichMedia detected in {}: /RichMedia={}", evidence.getName(), result.getRichMedia());
                }

                if (result.getColorsOver2pow24() > 0) {
                    findings.add("Colour space overflow indicator detected (/Colors > 2^24)");
                    log.warn("Colour space overflow in {}", evidence.getName());
                }

                if (result.getObj() != result.getEndobj()) {
                    findings.add("Mismatched obj/endobj counts (obj=" + result.getObj()
                            + ", endobj=" + result.getEndobj() + ") — possible corruption or obfuscation");
                    log.warn("Mismatched obj/endobj in {}: obj={}, endobj={}", evidence.getName(), result.getObj(), result.getEndobj());
                }

                if (result.getStream() != result.getEndstream()) {
                    findings.add("Mismatched stream/endstream counts (stream=" + result.getStream()
                            + ", endstream=" + result.getEndstream() + ")");
                    log.warn("Mismatched stream/endstream in {}: stream={}, endstream={}", evidence.getName(), result.getStream(), result.getEndstream());
                }
            }
        }

        // 3. Tag item if any finding was raised
        if (!findings.isEmpty()) {
            evidence.addCategory("Suspicious PDFs");
            evidence.setExtraAttribute("suspicious_pdf", true);
            evidence.setExtraAttribute("suspicious_reason", String.join("; ", findings));
            log.info("Suspicious PDF flagged: {} - Reasons: {}", evidence.getName(), String.join("; ", findings));
        } else {
            log.debug("PDF analysis complete (clean): {}", evidence.getName());
        }
    }

    @Override
    public void finish() {
        log.info("PDF Analyzer plugin finished");
    }
}
