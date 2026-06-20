package com.scso.reporting;

import java.awt.Color;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;
import com.scso.vulnerability.Severity;

/**
 * Renders a scan into a professional PDF report at {@code {outputDir}/{scanId}.pdf}
 * using PDFBox primitives (no external table library).
 *
 * <p>Isolated service: reads only {@link ScanEntity}, {@link DependencyEntity},
 * and {@link ScanVulnerabilityEntity}. Layout is A4 with 1-inch margins,
 * Helvetica throughout, severity-colored headings, and automatic page breaks.
 */
@Service
public class PdfReporter {

    private static final Logger log = LoggerFactory.getLogger(PdfReporter.class);

    private static final PDFont FONT = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
    private static final PDFont FONT_BOLD = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);

    private final Path outputDir;

    public PdfReporter() {
        this(Paths.get(ReportConfig.OUTPUT_DIR));
    }

    public PdfReporter(Path outputDir) {
        this.outputDir = outputDir;
    }

    /**
     * Generates the PDF report and returns the written file.
     *
     * @throws IOException if the scan is null, the output directory cannot be
     *                     created, or the document cannot be written
     */
    public File generate(ScanEntity scan, List<DependencyEntity> dependencies,
            List<ScanVulnerabilityEntity> vulnerabilities) throws IOException {

        if (scan == null) {
            throw new IOException("Cannot generate PDF report: scan is null");
        }
        String scanId = scan.getId() != null ? scan.getId().toString() : ReportConfig.UNKNOWN_SCAN_ID;
        Path target = prepareTarget(scanId);

        try (PDDocument document = new PDDocument()) {
            Layout layout = new Layout(document);
            writeCover(layout, scan);
            writeSummary(layout, dependencies, vulnerabilities);
            writeVulnerabilities(layout, vulnerabilities);
            layout.close();
            document.save(target.toFile());
        } catch (IOException e) {
            log.error("Failed to write PDF report to {}", target, e);
            throw new IOException("Failed to write PDF report: " + target, e);
        }

        log.info("PDF report written to {}", target);
        return target.toFile();
    }

    private Path prepareTarget(String scanId) throws IOException {
        try {
            Files.createDirectories(outputDir);
        } catch (IOException e) {
            log.error("Failed to create report output directory {}", outputDir, e);
            throw new IOException("Failed to create report output directory: " + outputDir, e);
        }
        return outputDir.resolve(scanId + ".pdf");
    }

    // --- sections ---

    private void writeCover(Layout layout, ScanEntity scan) throws IOException {
        layout.line("Supply Chain Security Scan Report", FONT_BOLD,
                ReportConfig.TITLE_FONT_SIZE, ReportConfig.COLOR_TEXT, 0);
        layout.gap(ReportConfig.LINE_GAP);
        layout.line("Project: " + na(scan.getProjectPath()), FONT, ReportConfig.CONTENT_FONT_SIZE,
                ReportConfig.COLOR_TEXT, 0);
        layout.line("Type: " + na(scan.getProjectType()), FONT, ReportConfig.CONTENT_FONT_SIZE,
                ReportConfig.COLOR_TEXT, 0);
        layout.line("Status: " + na(scan.getScanStatus()), FONT, ReportConfig.CONTENT_FONT_SIZE,
                ReportConfig.COLOR_TEXT, 0);
    }

    private void writeSummary(Layout layout, List<DependencyEntity> dependencies,
            List<ScanVulnerabilityEntity> vulnerabilities) throws IOException {

        Map<Severity, Long> counts = ReportFormatter.countBySeverity(vulnerabilities);
        long total = counts.values().stream().mapToLong(Long::longValue).sum();
        int dependencyCount = dependencies == null ? 0 : dependencies.size();

        layout.gap(ReportConfig.SECTION_FONT_SIZE);
        layout.line("Summary", FONT_BOLD, ReportConfig.SECTION_FONT_SIZE, ReportConfig.COLOR_TEXT, 0);
        layout.line("Total Dependencies: " + dependencyCount, FONT, ReportConfig.CONTENT_FONT_SIZE,
                ReportConfig.COLOR_TEXT, 0);
        layout.line("Vulnerabilities Found: " + total, FONT, ReportConfig.CONTENT_FONT_SIZE,
                ReportConfig.COLOR_TEXT, 0);
        for (Severity severity : ReportConfig.SEVERITY_ORDER) {
            long count = counts.getOrDefault(severity, 0L);
            if (count > 0) {
                layout.line(severity + ": " + count, FONT, ReportConfig.CONTENT_FONT_SIZE,
                        ReportFormatter.severityColor(severity), 12);
            }
        }
    }

    private void writeVulnerabilities(Layout layout, List<ScanVulnerabilityEntity> vulnerabilities)
            throws IOException {

        Map<Severity, List<ScanVulnerabilityEntity>> grouped =
                ReportFormatter.groupBySeverity(vulnerabilities);

        for (Map.Entry<Severity, List<ScanVulnerabilityEntity>> entry : grouped.entrySet()) {
            Severity severity = entry.getKey();
            String color = ReportFormatter.severityColor(severity);

            layout.gap(ReportConfig.SECTION_FONT_SIZE);
            layout.line(severity + " Issues", FONT_BOLD, ReportConfig.SECTION_FONT_SIZE, color, 0);

            for (ScanVulnerabilityEntity sv : entry.getValue()) {
                writeVulnerability(layout, sv, color);
            }
        }
    }

    private void writeVulnerability(Layout layout, ScanVulnerabilityEntity sv, String color)
            throws IOException {

        VulnerabilityEntity vuln = sv.getVulnerability();
        String id = vuln != null && vuln.getId() != null ? vuln.getId() : ReportConfig.NOT_AVAILABLE;
        Severity severity = ReportFormatter.parseSeverity(vuln == null ? null : vuln.getSeverity());

        layout.gap(ReportConfig.LINE_GAP);
        layout.line(id + " (" + severity + ")", FONT_BOLD, ReportConfig.CONTENT_FONT_SIZE, color, 0);
        layout.line("Dependency: " + ReportFormatter.dependencyDisplay(sv), FONT,
                ReportConfig.CONTENT_FONT_SIZE, ReportConfig.COLOR_TEXT, 12);
        layout.line("Source: " + na(vuln == null ? null : vuln.getSource()), FONT,
                ReportConfig.CONTENT_FONT_SIZE, ReportConfig.COLOR_TEXT, 12);
        layout.line("CVSS Score: " + cvss(vuln), FONT,
                ReportConfig.CONTENT_FONT_SIZE, ReportConfig.COLOR_TEXT, 12);
        layout.line("Published: " + published(vuln), FONT,
                ReportConfig.CONTENT_FONT_SIZE, ReportConfig.COLOR_TEXT, 12);
        layout.paragraph("Description: " + na(vuln == null ? null : vuln.getDescription()), FONT,
                ReportConfig.CONTENT_FONT_SIZE, ReportConfig.COLOR_TEXT, 12);
    }

    // --- helpers ---

    private static String na(String value) {
        return value != null && !value.isBlank() ? value : ReportConfig.NOT_AVAILABLE;
    }

    private static String cvss(VulnerabilityEntity vuln) {
        return vuln != null && vuln.getCvssScore() != null
                ? String.valueOf(vuln.getCvssScore()) : ReportConfig.NOT_AVAILABLE;
    }

    private static String published(VulnerabilityEntity vuln) {
        return vuln != null && vuln.getPublishedDate() != null
                ? vuln.getPublishedDate().toString() : ReportConfig.NOT_AVAILABLE;
    }

    /** Drops characters outside WinAnsi printable range that PDFBox cannot encode. */
    private static String sanitize(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        for (char c : text.toCharArray()) {
            sb.append(c >= 0x20 && c <= 0x7E ? c : '?');
        }
        return sb.toString();
    }

    /**
     * Cursor-based page layout. Owns the document, the current page, and its
     * content stream; starts a new page automatically when vertical space runs
     * out (the page-break mechanism).
     */
    private static final class Layout {

        private final PDDocument document;
        private final float pageWidth;
        private PDPageContentStream stream;
        private float y;

        Layout(PDDocument document) throws IOException {
            this.document = document;
            this.pageWidth = PDRectangle.A4.getWidth();
            newPage();
        }

        private void newPage() throws IOException {
            if (stream != null) {
                stream.close();
            }
            PDPage page = new PDPage(PDRectangle.A4);
            document.addPage(page);
            stream = new PDPageContentStream(document, page);
            y = page.getMediaBox().getHeight() - ReportConfig.PAGE_MARGIN;
        }

        private void ensureSpace(float needed) throws IOException {
            if (y - needed < ReportConfig.PAGE_MARGIN) {
                newPage();
            }
        }

        void gap(float amount) {
            y -= amount;
        }

        /** Draws one line at the given indent; wraps to a new page if needed. */
        void line(String text, PDFont font, float size, String hexColor, float indent)
                throws IOException {
            float advance = size + ReportConfig.LINE_GAP;
            ensureSpace(advance);
            Color color = Color.decode(hexColor);
            stream.beginText();
            stream.setFont(font, size);
            stream.setNonStrokingColor(color.getRed() / 255f, color.getGreen() / 255f,
                    color.getBlue() / 255f);
            stream.newLineAtOffset(ReportConfig.PAGE_MARGIN + indent, y);
            stream.showText(sanitize(text));
            stream.endText();
            y -= advance;
        }

        /** Word-wraps long text to the content width, drawing one line at a time. */
        void paragraph(String text, PDFont font, float size, String hexColor, float indent)
                throws IOException {
            float maxWidth = pageWidth - 2 * ReportConfig.PAGE_MARGIN - indent;
            for (String wrapped : wrap(sanitize(text), font, size, maxWidth)) {
                line(wrapped, font, size, hexColor, indent);
            }
        }

        private static List<String> wrap(String text, PDFont font, float size, float maxWidth)
                throws IOException {
            List<String> lines = new ArrayList<>();
            if (text.isEmpty()) {
                return lines;
            }
            StringBuilder current = new StringBuilder();
            for (String word : text.split("\\s+")) {
                String candidate = current.length() == 0 ? word : current + " " + word;
                float width = font.getStringWidth(candidate) / 1000 * size;
                if (width > maxWidth && current.length() > 0) {
                    lines.add(current.toString());
                    current = new StringBuilder(word);
                } else {
                    current = new StringBuilder(candidate);
                }
            }
            if (current.length() > 0) {
                lines.add(current.toString());
            }
            return lines;
        }

        void close() throws IOException {
            if (stream != null) {
                stream.close();
                stream = null;
            }
        }
    }
}
