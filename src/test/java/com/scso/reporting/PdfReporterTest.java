package com.scso.reporting;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;
import com.scso.vulnerability.Severity;

class PdfReporterTest {

    @TempDir
    Path tempDir;

    private PdfReporter reporter;
    private ScanEntity scan;
    private List<DependencyEntity> dependencies;
    private List<ScanVulnerabilityEntity> vulnerabilities;

    @BeforeEach
    void setUp() {
        reporter = new PdfReporter(tempDir);
        scan = new ScanEntity("/path/to/project", "MAVEN");
        scan.setScanStatus("COMPLETED");
        scan.setCompletedAt(LocalDateTime.of(2026, 6, 20, 14, 35, 0));

        dependencies = List.of(new DependencyEntity("log4j-core", "2.14.0", "MAVEN", "compile"));
        vulnerabilities = List.of(
                link(vuln("CVE-2021-44228", "Log4Shell", "CRITICAL", 10.0, "NVD"), "log4j-core", "2.14.0"),
                link(vuln("CVE-2021-0001", "High bug", "HIGH", 8.0, "GITHUB"), "log4j-core", "2.14.0"));
    }

    private static VulnerabilityEntity vuln(String id, String title, String severity,
            Double cvss, String source) {
        VulnerabilityEntity v = new VulnerabilityEntity(id, title, severity, cvss, source);
        v.setDescription("Apache Log4j2 versions before 2.17.0 are vulnerable to remote code execution.");
        v.setPublishedDate(LocalDate.of(2021, 12, 10));
        return v;
    }

    private static ScanVulnerabilityEntity link(VulnerabilityEntity v, String depName, String depVersion) {
        return new ScanVulnerabilityEntity(v, depName, depVersion);
    }

    private static String textOf(File file) throws IOException {
        try (PDDocument document = Loader.loadPDF(file)) {
            return new PDFTextStripper().getText(document);
        }
    }

    @Test
    @DisplayName("generate creates a .pdf file named after the scan id")
    void generate_createsPdfFileNamedByScanId() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        assertThat(file).exists().isFile();
        assertThat(file.getName()).isEqualTo(scan.getId() + ".pdf");
    }

    @Test
    @DisplayName("generated PDF opens without corruption")
    void generate_producesReadablePdf() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        try (PDDocument document = Loader.loadPDF(file)) {
            assertThat(document.getNumberOfPages()).isGreaterThanOrEqualTo(1);
        }
    }

    @Test
    @DisplayName("PDF text includes every vulnerability id")
    void generate_textIncludesAllVulnerabilities() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        assertThat(textOf(file))
                .contains("CVE-2021-44228")
                .contains("CVE-2021-0001")
                .contains("log4j-core");
    }

    @Test
    @DisplayName("page breaks occur when content overflows a page")
    void generate_paginatesLongReports() throws IOException {
        List<ScanVulnerabilityEntity> many = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            many.add(link(vuln(String.format("CVE-2021-%05d", i), "Bug " + i, "HIGH", 7.5, "NVD"),
                    "lib-" + i, "1.0.0"));
        }

        File file = reporter.generate(scan, dependencies, many);

        try (PDDocument document = Loader.loadPDF(file)) {
            assertThat(document.getNumberOfPages()).isGreaterThanOrEqualTo(2);
        }
    }

    @Test
    @DisplayName("font sizes descend title > section > content")
    void config_fontSizesAreOrdered() {
        assertThat(ReportConfig.TITLE_FONT_SIZE).isGreaterThan(ReportConfig.SECTION_FONT_SIZE);
        assertThat(ReportConfig.SECTION_FONT_SIZE).isGreaterThan(ReportConfig.CONTENT_FONT_SIZE);
    }

    @Test
    @DisplayName("severity colors map to the configured palette")
    void formatter_severityColorsMatchPalette() {
        assertThat(ReportFormatter.severityColor(Severity.CRITICAL)).isEqualTo(ReportConfig.COLOR_CRITICAL);
        assertThat(ReportFormatter.severityColor(Severity.HIGH)).isEqualTo(ReportConfig.COLOR_HIGH);
        assertThat(ReportFormatter.severityColor(Severity.MEDIUM)).isEqualTo(ReportConfig.COLOR_MEDIUM);
        assertThat(ReportFormatter.severityColor(Severity.LOW)).isEqualTo(ReportConfig.COLOR_LOW);
    }

    @Test
    @DisplayName("output directory is created when missing")
    void generate_createsOutputDirectoryWhenMissing() throws IOException {
        Path nested = tempDir.resolve("nested").resolve("pdf");
        PdfReporter nestedReporter = new PdfReporter(nested);

        File file = nestedReporter.generate(scan, dependencies, vulnerabilities);

        assertThat(file).exists();
        assertThat(nested).isDirectory();
    }

    @Test
    @DisplayName("null scan throws IOException")
    void generate_nullScanThrowsIOException() {
        assertThatThrownBy(() -> reporter.generate(null, dependencies, vulnerabilities))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("scan is null");
    }
}
