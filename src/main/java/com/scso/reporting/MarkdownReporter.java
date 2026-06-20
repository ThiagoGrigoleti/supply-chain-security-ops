package com.scso.reporting;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.vulnerability.Severity;

/**
 * Renders a scan into a human-readable Markdown report at
 * {@code {outputDir}/{scanId}.md}.
 *
 * <p>Isolated service: reads only {@link ScanEntity}, {@link DependencyEntity},
 * and {@link ScanVulnerabilityEntity}; depends on no fetcher or command. The
 * default constructor writes under {@link ReportConfig#OUTPUT_DIR}; a second
 * constructor accepts an explicit directory for testing.
 */
@Service
public class MarkdownReporter {

    private static final Logger log = LoggerFactory.getLogger(MarkdownReporter.class);

    private final Path outputDir;

    public MarkdownReporter() {
        this(Paths.get(ReportConfig.OUTPUT_DIR));
    }

    public MarkdownReporter(Path outputDir) {
        this.outputDir = outputDir;
    }

    /**
     * Generates the Markdown report and returns the written file. A null scan
     * degrades gracefully to an "unknown-scan" report with N/A metadata.
     *
     * @throws IOException if the output directory cannot be created or the file
     *                     cannot be written (e.g. permission denied)
     */
    public File generate(ScanEntity scan, List<DependencyEntity> dependencies,
            List<ScanVulnerabilityEntity> vulnerabilities) throws IOException {

        String scanId = scan != null && scan.getId() != null
                ? scan.getId().toString()
                : ReportConfig.UNKNOWN_SCAN_ID;

        String content = render(scan, dependencies, vulnerabilities);
        Path target = prepareTarget(scanId);

        try {
            Files.writeString(target, content, StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.error("Failed to write Markdown report to {}", target, e);
            throw new IOException("Failed to write Markdown report: " + target, e);
        }

        log.info("Markdown report written to {}", target);
        return target.toFile();
    }

    private Path prepareTarget(String scanId) throws IOException {
        try {
            Files.createDirectories(outputDir);
        } catch (IOException e) {
            log.error("Failed to create report output directory {}", outputDir, e);
            throw new IOException("Failed to create report output directory: " + outputDir, e);
        }
        return outputDir.resolve(scanId + ".md");
    }

    private String render(ScanEntity scan, List<DependencyEntity> dependencies,
            List<ScanVulnerabilityEntity> vulnerabilities) {

        int dependencyCount = dependencies == null ? 0 : dependencies.size();
        Map<Severity, Long> counts = ReportFormatter.countBySeverity(vulnerabilities);
        Map<Severity, List<ScanVulnerabilityEntity>> grouped =
                ReportFormatter.groupBySeverity(vulnerabilities);

        StringBuilder md = new StringBuilder();
        md.append(ReportFormatter.formatTitle("Supply Chain Security Scan Report"));
        md.append(ReportFormatter.formatHeader(scan));
        md.append(ReportFormatter.formatSummary(scan, dependencyCount, counts));

        for (Map.Entry<Severity, List<ScanVulnerabilityEntity>> entry : grouped.entrySet()) {
            md.append("## ").append(sectionLabel(entry.getKey())).append("\n\n");
            for (ScanVulnerabilityEntity sv : entry.getValue()) {
                md.append(ReportFormatter.formatVulnerability(
                        sv.getVulnerability(), ReportFormatter.dependencyDisplay(sv)));
            }
        }

        md.append(ReportFormatter.formatFooter());
        return md.toString();
    }

    private static String sectionLabel(Severity severity) {
        return switch (severity) {
            case CRITICAL -> "Critical Issues";
            case HIGH -> "High Issues";
            case MEDIUM -> "Medium Issues";
            case LOW -> "Low Issues";
            case UNKNOWN -> "Unclassified Issues";
        };
    }
}
