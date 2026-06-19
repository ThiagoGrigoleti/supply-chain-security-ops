package com.scso.cli;

import java.io.PrintWriter;
import java.util.concurrent.Callable;

import org.springframework.stereotype.Component;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

@Component
@Command(
        name = "report",
        description = "Generate reports from stored scan history",
        mixinStandardHelpOptions = true)
public class ReportCommand implements Callable<Integer> {

    @Option(names = {"-o", "--output"}, description = "Output directory", defaultValue = "./cli-output")
    private String output;

    @Spec
    private CommandSpec spec;

    @Override
    public Integer call() {
        PrintWriter out = outputWriter();
        out.println("Report output: " + output);
        out.println("Report generation will use stored scan history.");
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
