package com.scso.scanner;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.scso.util.Dependency;
import com.scso.util.ProjectType;

/**
 * Generates a Software Bill of Materials by shelling out to the Syft CLI and
 * parsing its CycloneDX JSON output into {@link Dependency} values compatible
 * with {@link DependencyParser}.
 *
 * <p>Syft is an external tool — not bundled. It is located on the PATH or in a
 * set of fallback locations; if absent, generation fails with a clear install
 * hint. Execution uses {@link ProcessBuilder} only (no external process
 * library) with a configurable timeout.
 *
 * <p>Package-private seams ({@link #detectSyftPath()}, {@link #runProcess},
 * {@link #parseCycloneDxJson}, ...) keep the wrapper unit-testable without a
 * real Syft binary.
 */
@Service
public class SbomGenerator {

    private static final Logger log = LoggerFactory.getLogger(SbomGenerator.class);

    static final String INSTALL_HINT =
            "Syft not found. Install Syft: brew install syft "
                    + "or see https://github.com/anchore/syft";

    private final SyftConfig syftConfig;

    public SbomGenerator(SyftConfig syftConfig) {
        this.syftConfig = syftConfig;
    }

    /**
     * Generates an SBOM for {@code projectPath} using Syft and returns its
     * components as dependencies.
     *
     * @throws IllegalArgumentException if the path is blank or missing
     * @throws IllegalStateException    if Syft cannot be located
     * @throws IOException              on timeout, non-zero exit, or bad JSON
     */
    public List<Dependency> generateSbom(String projectPath) throws IOException {
        Path path = verifyPath(projectPath);
        String syftPath = detectSyftPath();
        String json = executeSyftCommand(syftPath, path.toString());
        List<Dependency> dependencies = parseCycloneDxJson(json);
        log.info("SBOM: {} components found", dependencies.size());
        return dependencies;
    }

    private Path verifyPath(String projectPath) {
        if (projectPath == null || projectPath.isBlank()) {
            throw new IllegalArgumentException("Project path must not be blank");
        }
        Path path = Paths.get(projectPath);
        if (!Files.exists(path)) {
            throw new IllegalArgumentException("Project path does not exist: " + projectPath);
        }
        return path;
    }

    /**
     * Locates the Syft binary: first on the PATH, then in fallback locations.
     *
     * @throws IllegalStateException if not found anywhere
     */
    String detectSyftPath() {
        String executable = syftExecutableName();

        for (String dir : pathDirectories()) {
            if (dir.isBlank()) {
                continue;
            }
            Path candidate = Paths.get(dir).resolve(executable);
            if (isExecutableFile(candidate)) {
                return candidate.toString();
            }
        }

        for (String location : fallbackLocations()) {
            if (isExecutableFile(Paths.get(location))) {
                return location;
            }
        }

        log.warn(INSTALL_HINT);
        throw new IllegalStateException(INSTALL_HINT);
    }

    /**
     * Runs {@code syft <projectPath> -o <format>}, returning stdout.
     *
     * @throws IOException on timeout, non-zero exit code, or process failure
     */
    String executeSyftCommand(String syftPath, String projectPath) throws IOException {
        List<String> command = List.of(syftPath, projectPath, "-o", syftConfig.getOutputFormat());
        log.debug("Executing Syft: {}", command);

        ProcessResult result = runProcess(command);

        if (result.timedOut()) {
            throw new IOException(
                    "Syft timed out after " + syftConfig.getTimeoutSeconds() + "s");
        }
        if (!result.stderr().isBlank()) {
            log.warn("Syft stderr: {}", result.stderr().strip());
        }
        if (result.exitCode() != 0) {
            throw new IOException("Syft exited with code " + result.exitCode());
        }
        return result.stdout();
    }

    /**
     * Parses CycloneDX JSON, extracting {@code components[]} into dependencies.
     * Components with a null/blank or unsupported purl are skipped with a warning.
     *
     * @throws IOException if the JSON is malformed
     */
    List<Dependency> parseCycloneDxJson(String json) throws IOException {
        List<Dependency> dependencies = new ArrayList<>();
        try {
            JsonObject root = JsonParser.parseString(json).getAsJsonObject();
            JsonArray components = root.getAsJsonArray("components");
            if (components == null) {
                log.warn("Syft output contained no 'components' array");
                return dependencies;
            }

            for (JsonElement element : components) {
                if (!element.isJsonObject()) {
                    continue;
                }
                addComponent(dependencies, element.getAsJsonObject());
            }
            return dependencies;
        } catch (JsonSyntaxException | IllegalStateException exception) {
            throw new IOException("Failed to parse Syft JSON output", exception);
        }
    }

    private void addComponent(List<Dependency> dependencies, JsonObject component) {
        String purl = stringMember(component, "purl");
        if (purl == null) {
            log.warn("Component '{}' has no purl; skipping", stringMember(component, "name"));
            return;
        }

        String type = inferProjectType(purl);
        if (type == null) {
            log.warn("Unsupported purl scheme in '{}'; skipping", purl);
            return;
        }

        String name = stringMember(component, "name");
        if (name == null || name.isBlank()) {
            log.warn("Component with purl '{}' has no name; skipping", purl);
            return;
        }

        dependencies.add(new Dependency(
                name, stringMember(component, "version"), ProjectType.valueOf(type)));
    }

    /**
     * Maps a purl scheme to a {@link ProjectType} name.
     *
     * @return "MAVEN", "NPM", "COMPOSER", or {@code null} if unsupported/blank
     */
    String inferProjectType(String purl) {
        if (purl == null || purl.isBlank()) {
            return null;
        }
        String lower = purl.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("pkg:")) {
            return null;
        }
        String rest = lower.substring("pkg:".length());
        int slash = rest.indexOf('/');
        String scheme = slash >= 0 ? rest.substring(0, slash) : rest;
        return switch (scheme) {
            case "maven" -> "MAVEN";
            case "npm" -> "NPM";
            case "composer" -> "COMPOSER";
            default -> null;
        };
    }

    // --- process / environment seams (overridable for tests) ---

    /** Runs the command with a timeout, draining stdout and stderr. */
    ProcessResult runProcess(List<String> command) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(command);
        Process process = builder.start();

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<String> stdout = pool.submit(() -> readStream(process.getInputStream()));
            Future<String> stderr = pool.submit(() -> readStream(process.getErrorStream()));

            boolean finished = process.waitFor(syftConfig.getTimeoutSeconds(), TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new ProcessResult(-1, "", "", true);
            }
            return new ProcessResult(process.exitValue(), stdout.get(), stderr.get(), false);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while running Syft", exception);
        } catch (ExecutionException exception) {
            throw new IOException("Failed reading Syft output", exception);
        } finally {
            pool.shutdownNow();
        }
    }

    /** PATH directories, in order. */
    List<String> pathDirectories() {
        String pathEnv = System.getenv("PATH");
        if (pathEnv == null || pathEnv.isBlank()) {
            return List.of();
        }
        return List.of(pathEnv.split(java.io.File.pathSeparator));
    }

    /** Fallback Syft locations (delegates to config). */
    List<String> fallbackLocations() {
        return syftConfig.fallbackLocations();
    }

    /** Platform-specific Syft executable name. */
    String syftExecutableName() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("win") ? "syft.exe" : "syft";
    }

    private boolean isExecutableFile(Path path) {
        return Files.isRegularFile(path) && Files.isExecutable(path);
    }

    private static String readStream(InputStream stream) throws IOException {
        return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    }

    private static String stringMember(JsonObject object, String key) {
        JsonElement element = object.get(key);
        if (element == null || element.isJsonNull()) {
            return null;
        }
        return element.getAsString();
    }

    /** Result of a finished or timed-out process execution. */
    record ProcessResult(int exitCode, String stdout, String stderr, boolean timedOut) {
    }
}
