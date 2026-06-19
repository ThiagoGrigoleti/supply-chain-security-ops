package com.scso.cli;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.io.StringWriter;

import org.junit.jupiter.api.Test;

import picocli.CommandLine;

class ScanCommandTest {

    @Test
    void scanCommandPrintsInputAndReturnsSuccess() {
        ScanCommand command = new ScanCommand();
        CommandLine commandLine = new CommandLine(command);
        StringWriter output = new StringWriter();
        commandLine.setOut(new PrintWriter(output));

        int exitCode = commandLine.execute(
                "--output", "build/reports",
                "--format", "json",
                "https://github.com/example/repo");

        assertThat(exitCode).isZero();
        assertThat(output.toString())
                .contains("Scanning: https://github.com/example/repo")
                .contains("Output: build/reports")
                .contains("Format: json");
    }
}
