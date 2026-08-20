package xyz.rebasing.iped.plugin.tools;

import java.io.File;
import java.io.InputStream;

/**
 * Contract for extractors that produce a {@link PDFiDResult} from a PDF source.
 *
 * <p>Implementations may delegate to the external {@code pdfid.py} script,
 * a pure-Java parser, or any other backend — the calling code stays the same.
 */
public abstract class PDFMetadataExtractor {

    /**
     * Extracts PDFiD-style metadata from a PDF file on disk.
     *
     * @param pdfFile the PDF file to analyse
     * @return a populated {@link PDFiDResult}
     * @throws Exception if the file cannot be read or the underlying tool fails
     */
    public abstract PDFiDResult extract(File pdfFile) throws Exception;

    /**
     * Extracts PDFiD-style metadata from a raw PDF input stream.
     *
     * <p>Implementations that require a file path (e.g. external-process backends)
     * should write the stream to a temporary file, call {@link #extract(File)},
     * and clean up afterwards.
     *
     * @param pdfStream an open, non-null stream of PDF bytes
     * @param sourceName a human-readable name used in logging and result metadata
     * @return a populated {@link PDFiDResult}
     * @throws Exception if the stream cannot be read or the underlying tool fails
     */
    public abstract PDFiDResult extract(InputStream pdfStream, String sourceName) throws Exception;
}
