package com.scso;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

@SpringBootApplication
public class SupplyChainSecurityOpsApplication {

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
