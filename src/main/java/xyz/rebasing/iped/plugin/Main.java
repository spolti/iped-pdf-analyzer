package xyz.rebasing.iped.plugin;

import xyz.rebasing.iped.plugin.tools.PDFiDResult;
import xyz.rebasing.iped.plugin.tools.PdfIdExtractor;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Standalone CLI entry point.
 *
 * <p>Usage:
 * <pre>
 *   java -cp iped-pdf-analyzer-plugin-1.0.0.jar xyz.rebasing.iped.plugin.Main --scan &lt;file_or_dir&gt;
 * </pre>
 *
 * <p>Scans a single PDF or every {@code .pdf} file found recursively under a
 * directory and prints a pdfid-style report for each one.
 */
public class Main {

    // ANSI colours (disabled automatically when not in a real terminal)
    private static final boolean USE_COLOR = System.console() != null;
    private static final String RESET  = USE_COLOR ? "\u001B[0m"  : "";
    private static final String RED    = USE_COLOR ? "\u001B[31m" : "";
    private static final String YELLOW = USE_COLOR ? "\u001B[33m" : "";
    private static final String GREEN  = USE_COLOR ? "\u001B[32m" : "";
    private static final String BOLD   = USE_COLOR ? "\u001B[1m"  : "";
    private static final String CYAN   = USE_COLOR ? "\u001B[36m" : "";

    public static void main(String[] args) throws Exception {
        String scanPath = parseArgs(args);
        if (scanPath == null) {
            printUsage();
            System.exit(1);
        }

        File target = new File(scanPath);
        if (!target.exists()) {
            System.err.println("Error: path does not exist: " + scanPath);
            System.exit(1);
        }

        List<File> pdfs = collectPdfs(target);
        if (pdfs.isEmpty()) {
            System.err.println("No PDF files found under: " + scanPath);
            System.exit(1);
        }

        PdfIdExtractor extractor = new PdfIdExtractor();
        int suspicious = 0;

        for (File pdf : pdfs) {
            try {
                PDFiDResult result = extractor.extract(pdf);
                printReport(result);
                if (isSuspicious(result)) suspicious++;
            } catch (Exception e) {
                System.err.println("  [ERROR] " + pdf.getAbsolutePath() + ": " + e.getMessage());
            }
        }

        System.out.println(BOLD + "─".repeat(72) + RESET);
        System.out.printf("%sScanned: %d file(s)  |  Suspicious: %d%s%n",
                BOLD, pdfs.size(), suspicious, RESET);
    }

    // -------------------------------------------------------------------------
    // Report printer
    // -------------------------------------------------------------------------

    private static void printReport(PDFiDResult r) {
        List<String> findings = buildFindings(r);
        String statusColor = findings.isEmpty() ? GREEN : RED;
        String status      = findings.isEmpty() ? "CLEAN" : "SUSPICIOUS";

        System.out.println();
        System.out.println(BOLD + "─".repeat(72) + RESET);
        System.out.println(BOLD + CYAN + r.getFilePath() + RESET);
        System.out.printf("  %-30s %s%s%s%n", "Status:", statusColor + BOLD, status, RESET);
        System.out.printf("  %-30s %s%n", "PDF Header:",     nvl(r.getPdfHeader()));
        System.out.println();

        printTokenGroup("Structural", new String[][]{
            {"obj",        str(r.getObj())},
            {"endobj",     str(r.getEndobj())},
            {"stream",     str(r.getStream())},
            {"endstream",  str(r.getEndstream())},
            {"xref",       str(r.getXref())},
            {"trailer",    str(r.getTrailer())},
            {"startxref",  str(r.getStartxref())},
        });

        printTokenGroup("Pages & Security", new String[][]{
            {"/Page",      str(r.getPageCount())},
            {"/Encrypt",   flag(r.getEncrypt())},
            {"/ObjStm",    str(r.getObjStm())},
            {"Password protected",      yesNo(r.isPasswordProtected())},
            {"Certificate encrypted",   yesNo(r.isCertificateEncrypted())},
        });

        printTokenGroup("JavaScript / Actions", new String[][]{
            {"/JS",          flag(r.getJs())},
            {"/JavaScript",  flag(r.getJavaScript())},
            {"/AA",          flag(r.getAa())},
            {"/OpenAction",  flag(r.getOpenAction())},
            {"/Launch",      flag(r.getLaunch())},
        });

        printTokenGroup("Forms & Media", new String[][]{
            {"/AcroForm",     str(r.getAcroForm())},
            {"/JBIG2Decode",  flag(r.getJbig2Decode())},
            {"/RichMedia",    flag(r.getRichMedia())},
            {"/EmbeddedFile", flag(r.getEmbeddedFile())},
            {"/XFA",          str(r.getXfa())},
            {"/URI",          str(r.getUri())},
            {"/Colors > 2^24",flag(r.getColorsOver2pow24())},
        });

        if (!findings.isEmpty()) {
            System.out.println("  " + BOLD + RED + "Findings:" + RESET);
            for (String f : findings) {
                System.out.println("    " + RED + "• " + f + RESET);
            }
        }
    }

    private static void printTokenGroup(String title, String[][] rows) {
        System.out.println("  " + BOLD + YELLOW + title + RESET);
        for (String[] row : rows) {
            System.out.printf("    %-28s %s%n", row[0], row[1]);
        }
        System.out.println();
    }

    // -------------------------------------------------------------------------
    // Suspicious logic (mirrors SuspiciousPDFAnalyzerTask)
    // -------------------------------------------------------------------------

    private static List<String> buildFindings(PDFiDResult r) {
        List<String> findings = new ArrayList<>();

        if (r.getPdfHeader() == null || r.getPdfHeader().isEmpty())
            findings.add("Missing or malformed PDF header");
        if (r.isPasswordProtected())
            findings.add("Password-protected (Standard Security Handler)");
        else if (r.isEncrypted())
            findings.add("Encrypted — handler: " + (r.isCertificateEncrypted() ? "PubSec (certificate)" : "unknown"));
        if (r.hasJavaScript())
            findings.add("JavaScript detected (/JS=" + r.getJs() + ", /JavaScript=" + r.getJavaScript() + ")");
        if (r.hasAutoAction())
            findings.add("Auto-action detected (/AA=" + r.getAa() + ", /OpenAction=" + r.getOpenAction() + ")");
        if (r.getLaunch() > 0)
            findings.add("Launch action (/Launch=" + r.getLaunch() + ")");
        if (r.hasEmbeddedFile())
            findings.add("Embedded file (/EmbeddedFile=" + r.getEmbeddedFile() + ")");
        if (r.getJbig2Decode() > 0)
            findings.add("JBIG2Decode filter — possible exploit (/JBIG2Decode=" + r.getJbig2Decode() + ")");
        if (r.getRichMedia() > 0)
            findings.add("RichMedia (/RichMedia=" + r.getRichMedia() + ")");
        if (r.getColorsOver2pow24() > 0)
            findings.add("Colour space overflow (/Colors > 2^24)");
        if (r.getObj() != r.getEndobj())
            findings.add("Mismatched obj/endobj (obj=" + r.getObj() + ", endobj=" + r.getEndobj() + ")");
        if (r.getStream() != r.getEndstream())
            findings.add("Mismatched stream/endstream (stream=" + r.getStream() + ", endstream=" + r.getEndstream() + ")");

        return findings;
    }

    private static boolean isSuspicious(PDFiDResult r) {
        return !buildFindings(r).isEmpty();
    }

    // -------------------------------------------------------------------------
    // File collection
    // -------------------------------------------------------------------------

    private static List<File> collectPdfs(File root) {
        List<File> result = new ArrayList<>();
        if (root.isFile()) {
            if (root.getName().toLowerCase().endsWith(".pdf")) result.add(root);
        } else {
            collectPdfsRecursive(root, result);
        }
        return result;
    }

    private static void collectPdfsRecursive(File dir, List<File> result) {
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File child : children) {
            if (child.isDirectory()) {
                collectPdfsRecursive(child, result);
            } else if (child.getName().toLowerCase().endsWith(".pdf")) {
                result.add(child);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Argument parsing
    // -------------------------------------------------------------------------

    private static String parseArgs(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if ("--scan".equals(args[i])) return args[i + 1];
        }
        return null;
    }

    private static void printUsage() {
        System.out.println("Usage:");
        System.out.println("  java -cp iped-pdf-analyzer-plugin-1.0.0.jar \\\n"
                         + "       xyz.rebasing.iped.plugin.Main --scan <pdf_file_or_directory>");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -cp target/iped-pdf-analyzer-plugin-1.0.0.jar xyz.rebasing.iped.plugin.Main --scan ~/Downloads/suspect.pdf");
        System.out.println("  java -cp target/iped-pdf-analyzer-plugin-1.0.0.jar xyz.rebasing.iped.plugin.Main --scan ~/Downloads/PDFs/");
    }

    // -------------------------------------------------------------------------
    // Formatting helpers
    // -------------------------------------------------------------------------

    private static String str(int v)       { return String.valueOf(v); }
    private static String nvl(String s)    { return s != null && !s.isEmpty() ? s : "(none)"; }
    private static String yesNo(boolean b) { return b ? RED + "YES" + RESET : "no"; }
    private static String flag(int v) {
        return v > 0 ? RED + String.valueOf(v) + RESET : "0";
    }
}
