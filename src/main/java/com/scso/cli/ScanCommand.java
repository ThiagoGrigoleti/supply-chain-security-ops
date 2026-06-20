package com.scso.cli;

import java.io.PrintWriter;
import java.util.Map;
import java.util.concurrent.Callable;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.scso.scan.ReportingOrchestrator;
import com.scso.scan.ScanExecutionException;
import com.scso.scan.ScanResult;
import com.scso.vulnerability.Severity;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

@Component
@Command(
        name = "scan",
        description = "Scan project for vulnerabilities",
        mixinStandardHelpOptions = true)
public class ScanCommand implements Callable<Integer> {

    private static final Logger log = LoggerFactory.getLogger(ScanCommand.class);

    @Parameters(index = "0", description = "Path to project or GitHub URL")
    private String target;

    @Option(names = {"-s", "--source"},
            description = "Dependency source: auto, sbom, parse", defaultValue = "auto")
    private String source;

    @Option(names = {"-o", "--output"}, description = "Output directory", defaultValue = "./cli-output")
    private String output;

    @Option(names = {"-f", "--format"}, description = "Report format: md, pdf, both", defaultValue = "both")
    private String format;

    @Spec
    private CommandSpec spec;

    private final ReportingOrchestrator orchestrator;

    public ScanCommand(ReportingOrchestrator orchestrator) {
        this.orchestrator = orchestrator;
    }

    @Override
    public Integer call() {
        PrintWriter out = outputWriter();
        try {
            ScanResult result = orchestrator.orchestrate(target, source, output, format);
            printSummary(out, result);
            out.flush();
            return CommandLine.ExitCode.OK;
        } catch (ScanExecutionException exception) {
            log.error("Scan failed for {}", target, exception);
            PrintWriter err = errorWriter();
            err.println("Scan failed: " + exception.getMessage());
            err.flush();
            return CommandLine.ExitCode.SOFTWARE;
        }
    }

    private void printSummary(PrintWriter out, ScanResult result) {
        Map<Severity, Long> bySeverity = result.vulnerabilitiesBySeverity();
        out.printf("✓ Scan completed in %dms%n", result.durationMs());
        out.println("  Path: " + target);
        out.println("  Dependencies found: " + result.dependencyCount());
        out.printf("  Vulnerabilities: %d (Critical: %d, High: %d, Medium: %d, Low: %d)%n",
                result.vulnerabilityCount(),
                count(bySeverity, Severity.CRITICAL),
                count(bySeverity, Severity.HIGH),
                count(bySeverity, Severity.MEDIUM),
                count(bySeverity, Severity.LOW));
        out.println("  Reports:");
        if (result.markdownPath() != null) {
            out.println("    - " + result.markdownPath());
        }
        if (result.pdfPath() != null) {
            out.println("    - " + result.pdfPath());
        }
        if (result.markdownPath() == null && result.pdfPath() == null) {
            out.println("    - (none generated)");
        }
    }

    private static long count(Map<Severity, Long> bySeverity, Severity severity) {
        return bySeverity == null ? 0L : bySeverity.getOrDefault(severity, 0L);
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
}
