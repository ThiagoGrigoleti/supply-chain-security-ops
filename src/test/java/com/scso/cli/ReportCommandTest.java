package com.scso.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.scso.reporting.MarkdownReporter;
import com.scso.reporting.PdfReporter;
import com.scso.repository.ScanRepository;
import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;

import picocli.CommandLine;

class ReportCommandTest {

    private ScanRepository scanRepository;
    private MarkdownReporter markdownReporter;
    private PdfReporter pdfReporter;
    private List<Path> markdownOutputDirs;
    private List<Path> pdfOutputDirs;
    private CommandLine commandLine;
    private StringWriter out;
    private StringWriter err;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() throws Exception {
        scanRepository = mock(ScanRepository.class);
        markdownReporter = mock(MarkdownReporter.class);
        pdfReporter = mock(PdfReporter.class);
        markdownOutputDirs = new ArrayList<>();
        pdfOutputDirs = new ArrayList<>();

        ReportCommand command = new ReportCommand(
                scanRepository,
                outputDir -> {
                    markdownOutputDirs.add(outputDir);
                    return markdownReporter;
                },
                outputDir -> {
                    pdfOutputDirs.add(outputDir);
                    return pdfReporter;
                });

        commandLine = new CommandLine(command);
        out = new StringWriter();
        err = new StringWriter();
        commandLine.setOut(new PrintWriter(out));
        commandLine.setErr(new PrintWriter(err));

        when(markdownReporter.generate(any(ScanEntity.class), anyList(), anyList()))
                .thenAnswer(invocation -> reportFile(invocation.getArgument(0), "md"));
        when(pdfReporter.generate(any(ScanEntity.class), anyList(), anyList()))
                .thenAnswer(invocation -> reportFile(invocation.getArgument(0), "pdf"));
    }

    private File reportFile(ScanEntity scan, String extension) {
        return tempDir.resolve(scan.getId() + "." + extension).toFile();
    }

    private static ScanEntity sampleScan(String projectPath) {
        ScanEntity scan = new ScanEntity(projectPath, "MAVEN");
        scan.setId(UUID.randomUUID());
        scan.setScanStatus("COMPLETED");
        scan.setCreatedAt(LocalDateTime.of(2026, 6, 20, 10, 30, 0));
        scan.setCompletedAt(LocalDateTime.of(2026, 6, 20, 10, 31, 0));
        scan.addDependency(new DependencyEntity("log4j-core", "2.14.0", "MAVEN", "compile"));
        scan.addScanVulnerability(link(vuln("CVE-2021-44228", "CRITICAL"), "log4j-core", "2.14.0"));
        return scan;
    }

    private static ScanEntity scanWithoutVulnerabilities(String projectPath) {
        ScanEntity scan = new ScanEntity(projectPath, "NPM");
        scan.setId(UUID.randomUUID());
        scan.setCreatedAt(LocalDateTime.of(2026, 6, 20, 11, 0, 0));
        scan.addDependency(new DependencyEntity("left-pad", "1.3.0", "NPM", "production"));
        return scan;
    }

    private static VulnerabilityEntity vuln(String id, String severity) {
        VulnerabilityEntity vuln = new VulnerabilityEntity(id, "Title " + id, severity, 10.0, "NVD");
        vuln.setDescription("Description " + id);
        vuln.setPublishedDate(LocalDate.of(2021, 12, 10));
        return vuln;
    }

    private static ScanVulnerabilityEntity link(VulnerabilityEntity vuln, String name, String version) {
        return new ScanVulnerabilityEntity(vuln, name, version);
    }

    @Test
    void validUuidGeneratesReports() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute("--output", tempDir.toString(), scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(scanRepository).findById(scan.getId());
        verify(markdownReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        verify(pdfReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        assertThat(markdownOutputDirs).containsExactly(tempDir);
        assertThat(pdfOutputDirs).containsExactly(tempDir);
    }

    @Test
    void validProjectPathGeneratesReportsFromMostRecentScan() throws Exception {
        ScanEntity newest = sampleScan("/projects/app");
        ScanEntity older = sampleScan("/projects/app");
        when(scanRepository.findByProjectPathOrderByCreatedAtDesc("/projects/app"))
                .thenReturn(List.of(newest, older));

        int exitCode = commandLine.execute("--output", tempDir.toString(), "/projects/app");

        assertThat(exitCode).isZero();
        verify(markdownReporter).generate(newest, newest.getDependencies(), newest.getScanVulnerabilities());
        assertThat(out.toString()).contains(newest.getId().toString());
    }

    @Test
    void invalidUuidFallsBackToPathSearchAndReturnsOneWhenNotFound() {
        when(scanRepository.findByProjectPathOrderByCreatedAtDesc("not-a-uuid")).thenReturn(List.of());

        int exitCode = commandLine.execute("not-a-uuid");

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("No scan found for path: not-a-uuid");
        verify(scanRepository).findByProjectPathOrderByCreatedAtDesc("not-a-uuid");
        verifyNoInteractions(markdownReporter, pdfReporter);
    }

    @Test
    void missingUuidReturnsOne() {
        UUID id = UUID.randomUUID();
        when(scanRepository.findById(id)).thenReturn(Optional.empty());

        int exitCode = commandLine.execute(id.toString());

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("Scan not found: " + id);
        verifyNoInteractions(markdownReporter, pdfReporter);
    }

    @Test
    void missingProjectPathReturnsOne() {
        when(scanRepository.findByProjectPathOrderByCreatedAtDesc("/missing/path")).thenReturn(List.of());

        int exitCode = commandLine.execute("/missing/path");

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("No scan found for path: /missing/path");
        verifyNoInteractions(markdownReporter, pdfReporter);
    }

    @Test
    void mdFormatGeneratesOnlyMarkdown() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute("--format", "md", scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(markdownReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        verifyNoInteractions(pdfReporter);
    }

    @Test
    void pdfFormatGeneratesOnlyPdf() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute("--format", "pdf", scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(pdfReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        verifyNoInteractions(markdownReporter);
    }

    @Test
    void bothFormatGeneratesMarkdownAndPdf() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute("--format", "both", scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(markdownReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        verify(pdfReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
    }

    @Test
    void invalidFormatDefaultsToBoth() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute("--format", "zip", scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(markdownReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
        verify(pdfReporter).generate(scan, scan.getDependencies(), scan.getScanVulnerabilities());
    }

    @Test
    void scanWithNoVulnerabilitiesStillGeneratesReports() throws Exception {
        ScanEntity scan = scanWithoutVulnerabilities("/projects/clean");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        int exitCode = commandLine.execute(scan.getId().toString());

        assertThat(exitCode).isZero();
        verify(markdownReporter).generate(scan, scan.getDependencies(), List.of());
        verify(pdfReporter).generate(scan, scan.getDependencies(), List.of());
    }

    @Test
    void reportGenerationFailureReturnsOne() throws Exception {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));
        when(markdownReporter.generate(any(ScanEntity.class), anyList(), anyList()))
                .thenThrow(new IOException("disk full"));

        int exitCode = commandLine.execute("--format", "md", scan.getId().toString());

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("Report generation failed: disk full");
        verifyNoInteractions(pdfReporter);
    }

    @Test
    void summaryPrintsScanMetadataAndReportPaths() {
        ScanEntity scan = sampleScan("/projects/app");
        when(scanRepository.findById(scan.getId())).thenReturn(Optional.of(scan));

        commandLine.execute("--output", tempDir.toString(), scan.getId().toString());

        assertThat(out.toString())
                .contains("Reports regenerated")
                .contains("Scan ID: " + scan.getId())
                .contains("Original path: /projects/app")
                .contains("Scanned: 2026-06-20T10:30")
                .contains(scan.getId() + ".md")
                .contains(scan.getId() + ".pdf");
    }
}
