package com.scso.cli;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.function.Function;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.scso.reporting.MarkdownReporter;
import com.scso.reporting.PdfReporter;
import com.scso.repository.ScanRepository;
import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.scan.ScanExecutionException;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

@Component
@Command(
        name = "report",
        description = "Regenerate reports from a previous scan",
        mixinStandardHelpOptions = true)
public class ReportCommand implements Callable<Integer> {

    private static final Logger log = LoggerFactory.getLogger(ReportCommand.class);

    private static final int ERROR_EXIT_CODE = 1;
    private static final String FORMAT_MARKDOWN = "md";
    private static final String FORMAT_PDF = "pdf";
    private static final String FORMAT_BOTH = "both";
    private static final String DEFAULT_OUTPUT_DIR = "./cli-output";

    @Parameters(index = "0", description = "Scan ID (UUID) or project path")
    private String scanIdOrPath;

    @Option(names = {"-o", "--output"}, description = "Output directory", defaultValue = DEFAULT_OUTPUT_DIR)
    private String outputDir;

    @Option(names = {"-f", "--format"}, description = "Report format: md|pdf|both", defaultValue = FORMAT_BOTH)
    private String reportFormat;

    @Spec
    private CommandSpec spec;

    private final ScanRepository scanRepository;
    private final Function<Path, MarkdownReporter> markdownReporterFactory;
    private final Function<Path, PdfReporter> pdfReporterFactory;

    @Autowired
    public ReportCommand(ScanRepository scanRepository) {
        this(scanRepository, MarkdownReporter::new, PdfReporter::new);
    }

    ReportCommand(ScanRepository scanRepository,
            Function<Path, MarkdownReporter> markdownReporterFactory,
            Function<Path, PdfReporter> pdfReporterFactory) {
        this.scanRepository = scanRepository;
        this.markdownReporterFactory = markdownReporterFactory;
        this.pdfReporterFactory = pdfReporterFactory;
    }

    @Override
    @Transactional(readOnly = true)
    public Integer call() {
        try {
            ScanEntity scan = findScan(scanIdOrPath);
            List<DependencyEntity> dependencies = emptyIfNull(scan.getDependencies());
            List<ScanVulnerabilityEntity> vulnerabilities = emptyIfNull(scan.getScanVulnerabilities());

            GeneratedReports reports = generateReports(scan, dependencies, vulnerabilities);
            printSummary(outputWriter(), scan, reports);
            log.info("Reports regenerated for scan {}: markdown={}, pdf={}",
                    scan.getId(), pathOf(reports.markdown()), pathOf(reports.pdf()));
            return CommandLine.ExitCode.OK;
        } catch (ScanExecutionException exception) {
            log.error("Report regeneration failed for {}", scanIdOrPath, exception);
            printError(exception.getMessage());
            return ERROR_EXIT_CODE;
        } catch (IOException | RuntimeException exception) {
            log.error("Report generation failed for {}", scanIdOrPath, exception);
            printError("Report generation failed: " + exception.getMessage());
            return ERROR_EXIT_CODE;
        }
    }

    private ScanEntity findScan(String idOrPath) {
        try {
            return queryScanById(UUID.fromString(idOrPath));
        } catch (IllegalArgumentException exception) {
            return queryScanByPath(idOrPath);
        }
    }

    private ScanEntity queryScanById(UUID id) {
        return scanRepository.findById(id)
                .orElseThrow(() -> new ScanExecutionException("Scan not found: " + id, null));
    }

    private ScanEntity queryScanByPath(String path) {
        return scanRepository.findByProjectPathOrderByCreatedAtDesc(path)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ScanExecutionException("No scan found for path: " + path, null));
    }

    private GeneratedReports generateReports(ScanEntity scan, List<DependencyEntity> dependencies,
            List<ScanVulnerabilityEntity> vulnerabilities) throws IOException {

        Path directory = Path.of(normalizeOutputDir(outputDir));
        String format = normalizeFormat(reportFormat);

        File markdown = null;
        if (FORMAT_MARKDOWN.equals(format) || FORMAT_BOTH.equals(format)) {
            markdown = markdownReporterFactory.apply(directory)
                    .generate(scan, dependencies, vulnerabilities);
        }

        File pdf = null;
        if (FORMAT_PDF.equals(format) || FORMAT_BOTH.equals(format)) {
            pdf = pdfReporterFactory.apply(directory)
                    .generate(scan, dependencies, vulnerabilities);
        }

        return new GeneratedReports(markdown, pdf);
    }

    private void printSummary(PrintWriter out, ScanEntity scan, GeneratedReports reports) {
        out.println("\u2713 Reports regenerated");
        out.println("  Scan ID: " + scan.getId());
        out.println("  Original path: " + scan.getProjectPath());
        out.println("  Scanned: " + scan.getCreatedAt());
        out.println("  Reports:");
        if (reports.markdown() != null) {
            out.println("    - " + reports.markdown().getPath());
        }
        if (reports.pdf() != null) {
            out.println("    - " + reports.pdf().getPath());
        }
        out.flush();
    }

    private void printError(String message) {
        PrintWriter err = errorWriter();
        err.println("Report failed: " + message);
        err.flush();
    }

    private static String normalizeOutputDir(String value) {
        return value == null || value.isBlank() ? DEFAULT_OUTPUT_DIR : value;
    }

    private static String normalizeFormat(String value) {
        String format = value == null ? FORMAT_BOTH : value.trim().toLowerCase(Locale.ROOT);
        return switch (format) {
            case FORMAT_MARKDOWN, FORMAT_PDF, FORMAT_BOTH -> format;
            default -> {
                log.warn("Unknown report format '{}'; defaulting to '{}'", value, FORMAT_BOTH);
                yield FORMAT_BOTH;
            }
        };
    }

    private static String pathOf(File file) {
        return file == null ? null : file.getPath();
    }

    private static <T> List<T> emptyIfNull(List<T> values) {
        return values == null ? List.of() : values;
    }

    private PrintWriter outputWriter() {
        if (spec == null) {
            return new PrintWriter(System.out, true);
        }
        return spec.commandLine().getOut();
    }

    private PrintWriter errorWriter() {
        if (spec == null) {
            return new PrintWriter(System.err, true);
        }
        return spec.commandLine().getErr();
    }

    private record GeneratedReports(File markdown, File pdf) {
    }
}
