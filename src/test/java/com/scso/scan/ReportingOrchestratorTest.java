package com.scso.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;
import com.scso.scanner.DependencyParser;
import com.scso.scanner.SbomGenerator;
import com.scso.util.Dependency;
import com.scso.util.ProjectType;
import com.scso.vulnerability.GitHubAdvisoryFetcher;
import com.scso.vulnerability.NvdFetcher;
import com.scso.vulnerability.OsvFetcher;
import com.scso.vulnerability.Severity;
import com.scso.vulnerability.Vulnerability;
import com.scso.vulnerability.VulnerabilityAggregator;

class ReportingOrchestratorTest {

    private static final Dependency LOG4J = new Dependency("log4j-core", "2.14.0", ProjectType.MAVEN, "compile");

    private SbomGenerator sbomGenerator;
    private DependencyParser dependencyParser;
    private NvdFetcher nvdFetcher;
    private GitHubAdvisoryFetcher gitHubAdvisoryFetcher;
    private OsvFetcher osvFetcher;
    private ScanPersistenceService persistence;
    private ReportingOrchestrator orchestrator;

    @TempDir
    Path outputDir;

    @BeforeEach
    void setUp() {
        sbomGenerator = mock(SbomGenerator.class);
        dependencyParser = mock(DependencyParser.class);
        nvdFetcher = mock(NvdFetcher.class);
        gitHubAdvisoryFetcher = mock(GitHubAdvisoryFetcher.class);
        osvFetcher = mock(OsvFetcher.class);
        persistence = mock(ScanPersistenceService.class);
        orchestrator = new ReportingOrchestrator(
                sbomGenerator,
                dependencyParser,
                nvdFetcher,
                gitHubAdvisoryFetcher,
                osvFetcher,
                new VulnerabilityAggregator(),
                persistence);
    }

    private static Vulnerability vulnerability(String id, String source) {
        return new Vulnerability(id, "Title " + id, Severity.HIGH, 7.5, "Description",
                LocalDate.of(2021, 12, 10), null, source);
    }

    private static ScanEntity scanWithOneVulnerability() {
        ScanEntity scan = new ScanEntity("/projects/app", "MAVEN");
        scan.setStartedAt(LocalDateTime.now());
        scan.setCompletedAt(LocalDateTime.now());
        scan.addDependency(new DependencyEntity("log4j-core", "2.14.0", "MAVEN", "compile"));
        VulnerabilityEntity vuln = new VulnerabilityEntity(
                "CVE-2021-44228", "Log4Shell", Severity.CRITICAL.name(), 10.0, "NVD");
        vuln.setDescription("Remote code execution in Log4j");
        scan.addScanVulnerability(new ScanVulnerabilityEntity(vuln, "log4j-core", "2.14.0"));
        return scan;
    }

    private void stubFetchersEmpty() {
        when(nvdFetcher.fetchByDependency(anyString(), anyString())).thenReturn(List.of());
        when(gitHubAdvisoryFetcher.fetchByDependency(anyString(), anyString(), any())).thenReturn(List.of());
        when(osvFetcher.fetchByDependency(anyString(), anyString())).thenReturn(List.of());
    }

    private void stubPersistReturns(ScanEntity scan) {
        when(persistence.persistCompletedScan(anyString(), any(), anyList(), anyMap(), any(LocalDateTime.class)))
                .thenReturn(scan);
    }

    @Test
    void parseSourceUsesDependencyParserNotSbom() throws IOException {
        when(dependencyParser.parse("/projects/app")).thenReturn(List.of(LOG4J));
        stubFetchersEmpty();
        stubPersistReturns(scanWithOneVulnerability());

        orchestrator.orchestrate("/projects/app", "parse", outputDir.toString(), "md");

        verify(dependencyParser).parse("/projects/app");
        verify(sbomGenerator, never()).generateSbom(anyString());
    }

    @Test
    void sbomSourceUsesSbomGenerator() throws IOException {
        when(sbomGenerator.generateSbom("/projects/app")).thenReturn(List.of(LOG4J));
        stubFetchersEmpty();
        stubPersistReturns(scanWithOneVulnerability());

        orchestrator.orchestrate("/projects/app", "sbom", outputDir.toString(), "md");

        verify(sbomGenerator).generateSbom("/projects/app");
        verify(dependencyParser, never()).parse(anyString());
    }

    @Test
    void autoSourceFallsBackToParseWhenSbomFails() throws IOException {
        when(sbomGenerator.generateSbom("/projects/app")).thenThrow(new IOException("Syft not found"));
        when(dependencyParser.parse("/projects/app")).thenReturn(List.of(LOG4J));
        stubFetchersEmpty();
        stubPersistReturns(scanWithOneVulnerability());

        orchestrator.orchestrate("/projects/app", "auto", outputDir.toString(), "md");

        verify(sbomGenerator).generateSbom("/projects/app");
        verify(dependencyParser).parse("/projects/app");
    }

    @Test
    void fetchesThreeSourcesInParallel() {
        when(nvdFetcher.fetchByDependency("log4j-core", "2.14.0"))
                .thenAnswer(invocation -> sleepThenReturn(vulnerability("CVE-2021-1", "NVD")));
        when(gitHubAdvisoryFetcher.fetchByDependency("log4j-core", "2.14.0", "MAVEN"))
                .thenAnswer(invocation -> sleepThenReturn(vulnerability("CVE-2021-2", "GITHUB")));
        when(osvFetcher.fetchByDependency("log4j-core", "2.14.0"))
                .thenAnswer(invocation -> sleepThenReturn(vulnerability("CVE-2021-3", "OSV")));

        long start = System.nanoTime();
        Map<Dependency, List<Vulnerability>> result = orchestrator.fetchVulnerabilities(List.of(LOG4J));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        // Three 250ms sources run concurrently → well under the 750ms sequential cost.
        assertThat(elapsedMs).isLessThan(600);
        assertThat(result.get(LOG4J)).hasSize(3);
    }

    private static List<Vulnerability> sleepThenReturn(Vulnerability vulnerability) throws InterruptedException {
        Thread.sleep(250);
        return List.of(vulnerability);
    }

    @Test
    void emptyDependenciesStillPersistAndSkipFetching() {
        when(dependencyParser.parse("/projects/app")).thenReturn(List.of());
        ScanEntity emptyScan = new ScanEntity("/projects/app", null);
        emptyScan.setStartedAt(LocalDateTime.now());
        emptyScan.setCompletedAt(LocalDateTime.now());
        stubPersistReturns(emptyScan);

        ScanResult result = orchestrator.orchestrate("/projects/app", "parse", outputDir.toString(), "md");

        assertThat(result.dependencyCount()).isZero();
        assertThat(result.vulnerabilityCount()).isZero();
        verify(nvdFetcher, never()).fetchByDependency(anyString(), anyString());
        verify(persistence).persistCompletedScan(eq("/projects/app"), any(), eq(List.of()), anyMap(),
                any(LocalDateTime.class));
    }

    @Test
    void dependencyResolutionFailurePersistsFailedScanAndThrows() {
        when(dependencyParser.parse("/bad/path")).thenThrow(new IllegalArgumentException("path does not exist"));

        assertThatThrownBy(() -> orchestrator.orchestrate("/bad/path", "parse", outputDir.toString(), "both"))
                .isInstanceOf(ScanExecutionException.class);

        verify(persistence).persistFailedScan(eq("/bad/path"), any(), any(LocalDateTime.class), anyString());
        verify(persistence, never()).persistCompletedScan(anyString(), any(), anyList(), anyMap(), any());
    }

    @Test
    void markdownFormatGeneratesOnlyMarkdownReport() {
        when(dependencyParser.parse("/projects/app")).thenReturn(List.of(LOG4J));
        stubFetchersEmpty();
        stubPersistReturns(scanWithOneVulnerability());

        ScanResult result = orchestrator.orchestrate("/projects/app", "parse", outputDir.toString(), "md");

        assertThat(result.markdownPath()).isNotNull();
        assertThat(result.pdfPath()).isNull();
        assertThat(Files.exists(Path.of(result.markdownPath()))).isTrue();
    }

    @Test
    void bothFormatGeneratesMarkdownAndPdfReports() {
        when(dependencyParser.parse("/projects/app")).thenReturn(List.of(LOG4J));
        stubFetchersEmpty();
        stubPersistReturns(scanWithOneVulnerability());

        ScanResult result = orchestrator.orchestrate("/projects/app", "parse", outputDir.toString(), "both");

        assertThat(result.markdownPath()).isNotNull();
        assertThat(result.pdfPath()).isNotNull();
        assertThat(Files.exists(Path.of(result.markdownPath()))).isTrue();
        assertThat(Files.exists(Path.of(result.pdfPath()))).isTrue();
        assertThat(result.vulnerabilityCount()).isEqualTo(1);
        assertThat(result.vulnerabilitiesBySeverity().get(Severity.CRITICAL)).isEqualTo(1L);
    }
}
