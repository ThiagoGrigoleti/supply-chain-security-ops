package com.scso.scanner;

import java.nio.file.Paths;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration for the Syft CLI wrapper: execution timeout, SBOM output
 * format, and fallback binary locations.
 *
 * <p>Bound from properties under {@code scso.syft.*} with sensible defaults.
 * The no-arg constructor provides defaults for tests that build the config
 * directly without a Spring context.
 */
@Configuration
public class SyftConfig {

    /** Default Syft execution timeout (seconds). SBOM generation can be slow. */
    public static final long DEFAULT_TIMEOUT_SECONDS = 30;

    /** Default Syft output format; yields the CycloneDX {@code components[]} schema. */
    public static final String DEFAULT_OUTPUT_FORMAT = "cyclonedx-json";

    private final long timeoutSeconds;
    private final String outputFormat;

    public SyftConfig() {
        this(DEFAULT_TIMEOUT_SECONDS, DEFAULT_OUTPUT_FORMAT);
    }

    @Autowired
    public SyftConfig(
            @Value("${scso.syft.timeout-seconds:30}") long timeoutSeconds,
            @Value("${scso.syft.output-format:cyclonedx-json}") String outputFormat) {
        this.timeoutSeconds = timeoutSeconds;
        this.outputFormat = outputFormat;
    }

    public long getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public String getOutputFormat() {
        return outputFormat;
    }

    /** Common locations to probe when Syft is not on the PATH. */
    public List<String> fallbackLocations() {
        String home = System.getProperty("user.home", "");
        return List.of(
                "/usr/local/bin/syft",
                "/usr/bin/syft",
                "C:\\Program Files\\Syft\\syft.exe",
                Paths.get(home, ".local", "bin", "syft").toString());
    }
}
