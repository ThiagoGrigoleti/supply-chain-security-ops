package com.scso;

import com.scso.cli.ScsoCommand;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import picocli.CommandLine;

@SpringBootApplication
public class SupplyChainSecurityOpsApplication implements CommandLineRunner, ExitCodeGenerator {

    private final ScsoCommand rootCommand;
    private final CommandLine.IFactory commandFactory;
    private int exitCode;

    public SupplyChainSecurityOpsApplication(ScsoCommand rootCommand, CommandLine.IFactory commandFactory) {
        this.rootCommand = rootCommand;
        this.commandFactory = commandFactory;
    }

    public static void main(String[] args) {
        suppressAccidentalSpringDebug();
        ConfigurableApplicationContext context = new SpringApplicationBuilder(SupplyChainSecurityOpsApplication.class)
                .addCommandLineProperties(false)
                .logStartupInfo(false)
                .web(WebApplicationType.NONE)
                .run(args);
        int exitCode = SpringApplication.exit(context);
        System.exit(exitCode);
    }

    @Override
    public void run(String... args) {
        exitCode = new CommandLine(rootCommand, commandFactory).execute(args);
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }

    static boolean shouldSuppressSpringDebug(String debugEnvironmentValue, String debugSystemProperty) {
        if (debugSystemProperty != null || debugEnvironmentValue == null || debugEnvironmentValue.isBlank()) {
            return false;
        }
        return !"true".equalsIgnoreCase(debugEnvironmentValue)
                && !"false".equalsIgnoreCase(debugEnvironmentValue);
    }

    private static void suppressAccidentalSpringDebug() {
        if (shouldSuppressSpringDebug(System.getenv("DEBUG"), System.getProperty("debug"))) {
            System.setProperty("debug", "false");
        }
    }
}
