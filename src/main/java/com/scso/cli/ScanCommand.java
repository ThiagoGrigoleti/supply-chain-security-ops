package com.scso.cli;

import java.io.PrintWriter;
import java.util.concurrent.Callable;

import org.springframework.stereotype.Component;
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

    @Parameters(index = "0", description = "Path to project or GitHub URL")
    private String target;

    @Option(names = {"-o", "--output"}, description = "Output directory", defaultValue = "./cli-output")
    private String output;

    @Option(names = {"-f", "--format"}, description = "Report format: json, markdown, pdf", defaultValue = "markdown")
    private String format;

    @Spec
    private CommandSpec spec;

    @Override
    public Integer call() {
        PrintWriter out = outputWriter();
        out.println("Scanning: " + target);
        out.println("Output: " + output);
        out.println("Format: " + format);
        out.flush();
        return CommandLine.ExitCode.OK;
    }

    private PrintWriter outputWriter() {
        if (spec == null) {
            return new PrintWriter(System.out, true);
        }
        return spec.commandLine().getOut();
    }
}
