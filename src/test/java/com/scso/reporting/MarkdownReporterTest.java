package com.scso.reporting;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;

class MarkdownReporterTest {

    @TempDir
    Path tempDir;

    private MarkdownReporter reporter;
    private ScanEntity scan;
    private List<DependencyEntity> dependencies;
    private List<ScanVulnerabilityEntity> vulnerabilities;

    @BeforeEach
    void setUp() {
        reporter = new MarkdownReporter(tempDir);
        scan = new ScanEntity("/path/to/project", "MAVEN");
        scan.setScanStatus("COMPLETED");
        scan.setStartedAt(LocalDateTime.of(2026, 6, 20, 14, 35, 0));
        scan.setCompletedAt(LocalDateTime.of(2026, 6, 20, 14, 35, 0));

        dependencies = List.of(
                new DependencyEntity("log4j-core", "2.14.0", "MAVEN", "compile"),
                new DependencyEntity("guava", "30.0", "MAVEN", "compile"));

        vulnerabilities = List.of(
                link(vuln("CVE-2020-0002", "Medium bug", "MEDIUM", 5.0, "NVD"), "guava", "30.0"),
                link(vuln("CVE-2021-44228", "Log4Shell", "CRITICAL", 10.0, "NVD"), "log4j-core", "2.14.0"),
                link(vuln("CVE-2021-0001", "High bug", "HIGH", 8.0, "GITHUB"), "log4j-core", "2.14.0"));
    }

    private static VulnerabilityEntity vuln(String id, String title, String severity,
            Double cvss, String source) {
        VulnerabilityEntity v = new VulnerabilityEntity(id, title, severity, cvss, source);
        v.setDescription("Description of " + id);
        v.setPublishedDate(LocalDate.of(2021, 12, 10));
        return v;
    }

    private static ScanVulnerabilityEntity link(VulnerabilityEntity v, String depName, String depVersion) {
        return new ScanVulnerabilityEntity(v, depName, depVersion);
    }

    private String read(File file) throws IOException {
        return Files.readString(file.toPath(), StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("generate creates a .md file named after the scan id")
    void generate_createsMarkdownFileNamedByScanId() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        assertThat(file).exists().isFile();
        assertThat(file.getName()).isEqualTo(scan.getId() + ".md");
    }

    @Test
    @DisplayName("report contains the project path")
    void report_containsProjectPath() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        assertThat(read(file)).contains("/path/to/project");
    }

    @Test
    @DisplayName("report contains the ISO-8601 scan timestamp")
    void report_containsIsoTimestamp() throws IOException {
        File file = reporter.generate(scan, dependencies, vulnerabilities);

        String expected = scan.getCompletedAt().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        assertThat(read(file)).contains(expected);
    }

    @Test
    @DisplayName("vulnerabilities are ordered CRITICAL > HIGH > MEDIUM")
    void report_ordersVulnerabilitiesBySeverity() throws IOException {
        String content = read(reporter.generate(scan, dependencies, vulnerabilities));

        int critical = content.indexOf("CVE-2021-44228");
        int high = content.indexOf("CVE-2021-0001");
        int medium = content.indexOf("CVE-2020-0002");

        assertThat(critical).isLessThan(high);
        assertThat(high).isLessThan(medium);
    }

    @Test
    @DisplayName("each vulnerability shows id, dependency, source and description")
    void report_showsVulnerabilityDetails() throws IOException {
        String content = read(reporter.generate(scan, dependencies, vulnerabilities));

        assertThat(content)
                .contains("CVE-2021-44228")
                .contains("log4j-core 2.14.0")
                .contains("NVD")
                .contains("Description of CVE-2021-44228");
    }

    @Test
    @DisplayName("summary counts dependencies and vulnerabilities correctly")
    void report_summaryCountsAreCorrect() throws IOException {
        String content = read(reporter.generate(scan, dependencies, vulnerabilities));

        assertThat(content)
                .contains("Total Dependencies:** 2")
                .contains("Vulnerabilities Found:** 3")
                .contains("Critical: 1")
                .contains("High: 1")
                .contains("Medium: 1");
    }

    @Test
    @DisplayName("output directory is created when missing")
    void generate_createsOutputDirectoryWhenMissing() throws IOException {
        Path nested = tempDir.resolve("nested").resolve("reports");
        MarkdownReporter nestedReporter = new MarkdownReporter(nested);

        File file = nestedReporter.generate(scan, dependencies, vulnerabilities);

        assertThat(file).exists();
        assertThat(nested).isDirectory();
    }

    @Test
    @DisplayName("directory creation failure throws IOException with a clear message")
    void generate_throwsIOExceptionWhenDirectoryCannotBeCreated() throws IOException {
        Path blocker = tempDir.resolve("blocker");
        Files.writeString(blocker, "i am a file, not a directory");
        MarkdownReporter blocked = new MarkdownReporter(blocker);

        assertThatThrownBy(() -> blocked.generate(scan, dependencies, vulnerabilities))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("output directory");
    }

    @Test
    @DisplayName("null scan degrades gracefully to an unknown-scan report")
    void generate_nullScanFallsBackGracefully() throws IOException {
        File file = reporter.generate(null, dependencies, vulnerabilities);

        assertThat(file.getName()).isEqualTo(ReportConfig.UNKNOWN_SCAN_ID + ".md");
        assertThat(read(file)).contains(ReportConfig.NOT_AVAILABLE);
    }
}
