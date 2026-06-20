package com.scso.cli;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.stereotype.Component;

import picocli.CommandLine;

@Component
public class ScsoCommandLineRunner implements CommandLineRunner, ExitCodeGenerator {

    private final ScsoCommand rootCommand;
    private final CommandLine.IFactory commandFactory;
    private int exitCode;

    public ScsoCommandLineRunner(ScsoCommand rootCommand, CommandLine.IFactory commandFactory) {
        this.rootCommand = rootCommand;
        this.commandFactory = commandFactory;
    }

    @Override
    public void run(String... args) {
        exitCode = new CommandLine(rootCommand, commandFactory).execute(args);
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }
}
