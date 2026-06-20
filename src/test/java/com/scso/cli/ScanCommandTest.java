package com.scso.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.scso.scan.ReportingOrchestrator;
import com.scso.scan.ScanExecutionException;
import com.scso.scan.ScanResult;
import com.scso.vulnerability.Severity;

import picocli.CommandLine;

class ScanCommandTest {

    private ReportingOrchestrator orchestrator;
    private ScanCommand command;
    private CommandLine commandLine;
    private StringWriter out;
    private StringWriter err;

    @BeforeEach
    void setUp() {
        orchestrator = mock(ReportingOrchestrator.class);
        command = new ScanCommand(orchestrator);
        commandLine = new CommandLine(command);
        out = new StringWriter();
        err = new StringWriter();
        commandLine.setOut(new PrintWriter(out));
        commandLine.setErr(new PrintWriter(err));
    }

    private static ScanResult sampleResult() {
        return new ScanResult(
                UUID.randomUUID(),
                5,
                3,
                Map.of(Severity.CRITICAL, 1L, Severity.HIGH, 1L, Severity.MEDIUM, 1L, Severity.LOW, 0L),
                "cli-output/scan.md",
                "cli-output/scan.pdf",
                1234L);
    }

    @Test
    void completedScanPrintsSummaryAndReturnsZero() {
        when(orchestrator.orchestrate(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(sampleResult());

        int exitCode = commandLine.execute("--source", "parse", "--output", "build/reports",
                "--format", "both", "/projects/app");

        assertThat(exitCode).isZero();
        assertThat(out.toString())
                .contains("Scan completed in 1234ms")
                .contains("Path: /projects/app")
                .contains("Dependencies found: 5")
                .contains("Vulnerabilities: 3 (Critical: 1, High: 1, Medium: 1, Low: 0)")
                .contains("cli-output/scan.md")
                .contains("cli-output/scan.pdf");
    }

    @Test
    void passesParsedOptionsToOrchestrator() {
        when(orchestrator.orchestrate(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(sampleResult());

        commandLine.execute("--source", "sbom", "--output", "out/dir", "--format", "md", "/projects/app");

        ArgumentCaptor<String> path = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> source = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> output = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> format = ArgumentCaptor.forClass(String.class);
        verify(orchestrator).orchestrate(path.capture(), source.capture(), output.capture(), format.capture());

        assertThat(path.getValue()).isEqualTo("/projects/app");
        assertThat(source.getValue()).isEqualTo("sbom");
        assertThat(output.getValue()).isEqualTo("out/dir");
        assertThat(format.getValue()).isEqualTo("md");
    }

    @Test
    void defaultsSourceToAutoAndFormatToBoth() {
        when(orchestrator.orchestrate(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(sampleResult());

        commandLine.execute("/projects/app");

        verify(orchestrator).orchestrate("/projects/app", "auto", "./cli-output", "both");
    }

    @Test
    void scanFailurePrintsErrorAndReturnsOne() {
        when(orchestrator.orchestrate(anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new ScanExecutionException("Failed to resolve dependencies for /bad/path",
                        new RuntimeException("path does not exist")));

        int exitCode = commandLine.execute("/bad/path");

        assertThat(exitCode).isEqualTo(CommandLine.ExitCode.SOFTWARE);
        assertThat(err.toString()).contains("Scan failed: Failed to resolve dependencies for /bad/path");
    }

    @Test
    void printsPlaceholderWhenNoReportsGenerated() {
        ScanResult noReports = new ScanResult(UUID.randomUUID(), 2, 0,
                Map.of(), null, null, 10L);
        when(orchestrator.orchestrate(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(noReports);

        commandLine.execute("/projects/app");

        assertThat(out.toString()).contains("(none generated)");
    }
}
