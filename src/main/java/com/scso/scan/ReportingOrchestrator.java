package com.scso.scan;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.scso.reporting.MarkdownReporter;
import com.scso.reporting.PdfReporter;
import com.scso.reporting.ReportConfig;
import com.scso.reporting.ReportFormatter;
import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.scanner.DependencyParser;
import com.scso.scanner.SbomGenerator;
import com.scso.util.Dependency;
import com.scso.vulnerability.GitHubAdvisoryFetcher;
import com.scso.vulnerability.NvdFetcher;
import com.scso.vulnerability.OsvFetcher;
import com.scso.vulnerability.Severity;
import com.scso.vulnerability.Vulnerability;
import com.scso.vulnerability.VulnerabilityAggregator;

/**
 * Orchestrates a full scan end-to-end: resolve dependencies, fetch
 * vulnerabilities from all sources in parallel, aggregate, persist, and render
 * reports. Wires together the otherwise-isolated scanner, fetcher, aggregator,
 * persistence, and reporting layers.
 *
 * <p>Fetching runs the three sources (NVD, GitHub Advisory, OSV) concurrently
 * per dependency and degrades gracefully: a failing source contributes an empty
 * list rather than failing the scan. Persistence is delegated to
 * {@link ScanPersistenceService} so it commits in a single transaction.
 */
@Service
public class ReportingOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ReportingOrchestrator.class);

    private static final String SOURCE_PARSE = "parse";
    private static final String SOURCE_SBOM = "sbom";
    private static final String SOURCE_AUTO = "auto";

    private static final String FORMAT_MARKDOWN = "md";
    private static final String FORMAT_PDF = "pdf";
    private static final String FORMAT_BOTH = "both";

    /** One worker per source so all three run concurrently for a dependency. */
    private static final int FETCH_THREADS = 3;

    private final SbomGenerator sbomGenerator;
    private final DependencyParser dependencyParser;
    private final NvdFetcher nvdFetcher;
    private final GitHubAdvisoryFetcher gitHubAdvisoryFetcher;
    private final OsvFetcher osvFetcher;
    private final VulnerabilityAggregator aggregator;
    private final ScanPersistenceService persistence;

    public ReportingOrchestrator(
            SbomGenerator sbomGenerator,
            DependencyParser dependencyParser,
            NvdFetcher nvdFetcher,
            GitHubAdvisoryFetcher gitHubAdvisoryFetcher,
            OsvFetcher osvFetcher,
            VulnerabilityAggregator aggregator,
            ScanPersistenceService persistence) {
        this.sbomGenerator = sbomGenerator;
        this.dependencyParser = dependencyParser;
        this.nvdFetcher = nvdFetcher;
        this.gitHubAdvisoryFetcher = gitHubAdvisoryFetcher;
        this.osvFetcher = osvFetcher;
        this.aggregator = aggregator;
        this.persistence = persistence;
    }

    /**
     * Runs a scan against {@code projectPath} and returns its result.
     *
     * @param sbomSource   {@code auto} (SBOM, falling back to parsing),
     *                     {@code sbom}, or {@code parse}
     * @param outputDir    directory for generated reports
     * @param reportFormat {@code md}, {@code pdf}, or {@code both}
     * @throws ScanExecutionException if dependencies cannot be resolved or the
     *                                scan cannot be persisted
     */
    public ScanResult orchestrate(String projectPath, String sbomSource, String outputDir, String reportFormat) {
        LocalDateTime startedAt = LocalDateTime.now();
        log.info("Scan started for {} (source={}, format={})", projectPath, sbomSource, reportFormat);

        List<Dependency> dependencies = resolveDependencies(projectPath, sbomSource, startedAt);
        String projectType = projectTypeOf(dependencies);

        if (dependencies.isEmpty()) {
            log.warn("No dependencies found for {}; recording an empty scan", projectPath);
        }

        Map<Dependency, List<Vulnerability>> vulnerabilities =
                dependencies.isEmpty() ? Map.of() : fetchVulnerabilities(dependencies);

        ScanEntity scan = persist(projectPath, projectType, dependencies, vulnerabilities, startedAt);

        ReportPaths reports = generateReports(scan, outputDir, reportFormat);

        Map<Severity, Long> bySeverity = ReportFormatter.countBySeverity(scan.getScanVulnerabilities());
        long durationMs = durationMs(startedAt, scan.getCompletedAt());
        log.info("Scan completed for {} in {}ms: {} dependencies, {} vulnerabilities",
                projectPath, durationMs, dependencies.size(), scan.getScanVulnerabilities().size());

        return new ScanResult(
                scan.getId(),
                dependencies.size(),
                scan.getScanVulnerabilities().size(),
                bySeverity,
                reports.markdownPath(),
                reports.pdfPath(),
                durationMs);
    }

    private List<Dependency> resolveDependencies(String projectPath, String sbomSource, LocalDateTime startedAt) {
        try {
            return generateDependencies(projectPath, sbomSource);
        } catch (RuntimeException exception) {
            log.error("Dependency resolution failed for {}: {}", projectPath, exception.getMessage());
            persistFailureQuietly(projectPath, null, startedAt, exception.getMessage());
            throw new ScanExecutionException("Failed to resolve dependencies for " + projectPath, exception);
        }
    }

    private ScanEntity persist(String projectPath, String projectType, List<Dependency> dependencies,
            Map<Dependency, List<Vulnerability>> vulnerabilities, LocalDateTime startedAt) {
        try {
            return persistence.persistCompletedScan(projectPath, projectType, dependencies, vulnerabilities, startedAt);
        } catch (RuntimeException exception) {
            log.error("Failed to persist scan for {}", projectPath, exception);
            persistFailureQuietly(projectPath, projectType, startedAt, exception.getMessage());
            throw new ScanExecutionException("Failed to persist scan for " + projectPath, exception);
        }
    }

    private void persistFailureQuietly(String projectPath, String projectType, LocalDateTime startedAt, String message) {
        try {
            persistence.persistFailedScan(projectPath, projectType, startedAt, message);
        } catch (RuntimeException exception) {
            log.error("Could not record FAILED scan for {}: {}", projectPath, exception.getMessage());
        }
    }

    // --- dependency resolution ---

    /** Resolves dependencies via SBOM or manifest parsing per the requested source. */
    List<Dependency> generateDependencies(String projectPath, String sbomSource) {
        String source = sbomSource == null ? SOURCE_AUTO : sbomSource.trim().toLowerCase(Locale.ROOT);
        return switch (source) {
            case SOURCE_PARSE -> dependencyParser.parse(projectPath);
            case SOURCE_SBOM, SOURCE_AUTO -> generateViaSbomWithFallback(projectPath);
            default -> {
                log.warn("Unknown SBOM source '{}'; defaulting to '{}'", sbomSource, SOURCE_AUTO);
                yield generateViaSbomWithFallback(projectPath);
            }
        };
    }

    private List<Dependency> generateViaSbomWithFallback(String projectPath) {
        try {
            return sbomGenerator.generateSbom(projectPath);
        } catch (IOException | RuntimeException exception) {
            log.warn("SBOM generation unavailable ({}); falling back to manifest parsing", exception.getMessage());
            return dependencyParser.parse(projectPath);
        }
    }

    private static String projectTypeOf(List<Dependency> dependencies) {
        for (Dependency dependency : dependencies) {
            if (dependency.type() != null) {
                return dependency.type().name();
            }
        }
        return null;
    }

    // --- parallel vulnerability fetching ---

    /**
     * Fetches and aggregates vulnerabilities for every dependency. For each
     * dependency the three sources run concurrently; results are merged by
     * {@link VulnerabilityAggregator}.
     */
    Map<Dependency, List<Vulnerability>> fetchVulnerabilities(List<Dependency> dependencies) {
        ExecutorService executor = Executors.newFixedThreadPool(FETCH_THREADS);
        try {
            Map<Dependency, List<Vulnerability>> result = new LinkedHashMap<>();
            for (Dependency dependency : dependencies) {
                result.put(dependency, fetchForDependency(dependency, executor));
            }
            return result;
        } finally {
            executor.shutdownNow();
        }
    }

    private List<Vulnerability> fetchForDependency(Dependency dependency, ExecutorService executor) {
        String name = dependency.name();
        String version = dependency.version();
        String projectType = dependency.type() == null ? null : dependency.type().name();

        CompletableFuture<List<Vulnerability>> nvd = CompletableFuture
                .supplyAsync(() -> nvdFetcher.fetchByDependency(name, version), executor)
                .exceptionally(throwable -> emptyOnError("NVD", name, throwable));
        CompletableFuture<List<Vulnerability>> github = CompletableFuture
                .supplyAsync(() -> gitHubAdvisoryFetcher.fetchByDependency(name, version, projectType), executor)
                .exceptionally(throwable -> emptyOnError("GitHub", name, throwable));
        CompletableFuture<List<Vulnerability>> osv = CompletableFuture
                .supplyAsync(() -> osvFetcher.fetchByDependency(name, version), executor)
                .exceptionally(throwable -> emptyOnError("OSV", name, throwable));

        CompletableFuture.allOf(nvd, github, osv).join();
        return aggregator.aggregate(nvd.join(), github.join(), osv.join());
    }

    private List<Vulnerability> emptyOnError(String source, String name, Throwable throwable) {
        log.warn("{} fetch failed for {}: {} -> empty", source, name, throwable.getMessage());
        return List.of();
    }

    // --- reporting ---

    private ReportPaths generateReports(ScanEntity scan, String outputDir, String reportFormat) {
        String format = reportFormat == null ? FORMAT_BOTH : reportFormat.trim().toLowerCase(Locale.ROOT);
        Path directory = Paths.get(outputDir == null || outputDir.isBlank() ? ReportConfig.OUTPUT_DIR : outputDir);
        List<DependencyEntity> dependencies = scan.getDependencies();
        List<ScanVulnerabilityEntity> vulnerabilities = scan.getScanVulnerabilities();

        String markdownPath = null;
        if (format.equals(FORMAT_MARKDOWN) || format.equals(FORMAT_BOTH)) {
            try {
                markdownPath = new MarkdownReporter(directory)
                        .generate(scan, dependencies, vulnerabilities).getPath();
            } catch (IOException | RuntimeException exception) {
                log.error("Failed to generate Markdown report for scan {}: {}", scan.getId(), exception.getMessage());
            }
        }

        String pdfPath = null;
        if (format.equals(FORMAT_PDF) || format.equals(FORMAT_BOTH)) {
            try {
                pdfPath = new PdfReporter(directory)
                        .generate(scan, dependencies, vulnerabilities).getPath();
            } catch (IOException | RuntimeException exception) {
                log.error("Failed to generate PDF report for scan {}: {}", scan.getId(), exception.getMessage());
            }
        }
        return new ReportPaths(markdownPath, pdfPath);
    }

    private static long durationMs(LocalDateTime startedAt, LocalDateTime completedAt) {
        LocalDateTime end = completedAt == null ? LocalDateTime.now() : completedAt;
        return Math.max(0, Duration.between(startedAt, end).toMillis());
    }

    /** Paths of the reports that were generated (null when a format was skipped or failed). */
    private record ReportPaths(String markdownPath, String pdfPath) {
    }
}
