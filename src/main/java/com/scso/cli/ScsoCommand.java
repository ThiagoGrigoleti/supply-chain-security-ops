package com.scso.cli;

import org.springframework.stereotype.Component;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

@Component
@Command(
        name = "scso",
        description = "Supply Chain Security Ops CLI",
        mixinStandardHelpOptions = true,
        subcommands = {
                ScanCommand.class,
                ReportCommand.class
        })
public class ScsoCommand implements Runnable {

    @Spec
    private CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }
}
