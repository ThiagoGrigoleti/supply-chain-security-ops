package com.scso.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;

import com.scso.scanner.SbomGenerator.ProcessResult;
import com.scso.util.Dependency;
import com.scso.util.ProjectType;

class SbomGeneratorTest {

    private static final String THREE_COMPONENTS_JSON = """
            {
              "bomFormat": "CycloneDX",
              "components": [
                {"type":"library","name":"log4j-core","version":"2.14.0",
                 "purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0"},
                {"type":"library","name":"express","version":"4.18.0",
                 "purl":"pkg:npm/express@4.18.0"},
                {"type":"library","name":"monolog/monolog","version":"2.3.0",
                 "purl":"pkg:composer/monolog/monolog@2.3.0"}
              ]
            }
            """;

    @TempDir
    Path tempDir;

    private SyftConfig config;

    @BeforeEach
    void setUp() {
        config = new SyftConfig();
    }

    private static void makeExecutable(Path file) throws IOException {
        try {
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE);
            Files.setPosixFilePermissions(file, perms);
        } catch (UnsupportedOperationException windows) {
            // Windows: regular files are reported executable by Files.isExecutable
        }
    }

    @Test
    @DisplayName("detectSyftPath finds Syft on the PATH")
    void detectSyftPath_findsSyftOnPath() throws IOException {
        Path binDir = Files.createDirectories(tempDir.resolve("bin"));
        SbomGenerator generator = new SbomGenerator(config);
        Path fakeSyft = binDir.resolve(generator.syftExecutableName());
        Files.createFile(fakeSyft);
        makeExecutable(fakeSyft);

        SbomGenerator onPath = new SbomGenerator(config) {
            @Override
            List<String> pathDirectories() {
                return List.of(binDir.toString());
            }

            @Override
            List<String> fallbackLocations() {
                return List.of();
            }
        };

        assertThat(onPath.detectSyftPath()).isEqualTo(fakeSyft.toString());
    }

    @Test
    @DisplayName("generateSbom executes 'syft <path> -o <format>' and returns parsed deps")
    void generateSbom_executesSyftWithProjectPath() throws IOException {
        List<List<String>> captured = new ArrayList<>();
        SbomGenerator generator = new SbomGenerator(config) {
            @Override
            String detectSyftPath() {
                return "syft";
            }

            @Override
            ProcessResult runProcess(List<String> command) {
                captured.add(command);
                return new ProcessResult(0, THREE_COMPONENTS_JSON, "", false);
            }
        };

        List<Dependency> deps = generator.generateSbom(tempDir.toString());

        assertThat(captured).hasSize(1);
        assertThat(captured.get(0))
                .containsSubsequence("syft", tempDir.toString(), "-o", config.getOutputFormat());
        assertThat(deps).hasSize(3);
    }

    @Test
    @DisplayName("parsing JSON with 3 components yields 3 dependencies")
    void parseCycloneDxJson_threeComponents() throws IOException {
        SbomGenerator generator = new SbomGenerator(config);

        List<Dependency> deps = generator.parseCycloneDxJson(THREE_COMPONENTS_JSON);

        assertThat(deps).hasSize(3);
        assertThat(deps).extracting(Dependency::name)
                .containsExactly("log4j-core", "express", "monolog/monolog");
    }

    @Test
    @DisplayName("purl scheme maps to MAVEN / NPM / COMPOSER")
    void inferProjectType_mapsKnownSchemes() {
        SbomGenerator generator = new SbomGenerator(config);

        assertThat(generator.inferProjectType("pkg:maven/org.foo/bar@1.0")).isEqualTo("MAVEN");
        assertThat(generator.inferProjectType("pkg:npm/express@4.18.0")).isEqualTo("NPM");
        assertThat(generator.inferProjectType("pkg:composer/monolog/monolog@2.3.0")).isEqualTo("COMPOSER");
        assertThat(generator.inferProjectType("pkg:pypi/requests@2.0")).isNull();
        assertThat(generator.inferProjectType(null)).isNull();
    }

    @Test
    @DisplayName("parsed dependencies carry the inferred project type")
    void parseCycloneDxJson_inferredTypes() throws IOException {
        SbomGenerator generator = new SbomGenerator(config);

        List<Dependency> deps = generator.parseCycloneDxJson(THREE_COMPONENTS_JSON);

        assertThat(deps).extracting(Dependency::type)
                .containsExactly(ProjectType.MAVEN, ProjectType.NPM, ProjectType.COMPOSER);
    }

    @Test
    @DisplayName("component with null purl is skipped")
    void parseCycloneDxJson_skipsNullPurl() throws IOException {
        String json = """
                {"components":[
                  {"type":"library","name":"no-purl-lib","version":"1.0.0"},
                  {"type":"library","name":"express","version":"4.18.0","purl":"pkg:npm/express@4.18.0"}
                ]}
                """;
        SbomGenerator generator = new SbomGenerator(config);

        List<Dependency> deps = generator.parseCycloneDxJson(json);

        assertThat(deps).hasSize(1);
        assertThat(deps.get(0).name()).isEqualTo("express");
    }

    @Test
    @DisplayName("malformed JSON throws IOException")
    void parseCycloneDxJson_badJsonThrows() {
        SbomGenerator generator = new SbomGenerator(config);

        assertThatThrownBy(() -> generator.parseCycloneDxJson("{ not valid json"))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("parse Syft JSON");
    }

    @Test
    @DisplayName("Syft not found throws IllegalStateException with install hint")
    void detectSyftPath_notFoundThrowsWithHint() {
        SbomGenerator generator = new SbomGenerator(config) {
            @Override
            List<String> pathDirectories() {
                return List.of();
            }

            @Override
            List<String> fallbackLocations() {
                return List.of();
            }
        };

        assertThatThrownBy(generator::detectSyftPath)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Install Syft")
                .hasMessageContaining("github.com/anchore/syft");
    }

    @Test
    @DisplayName("timeout produces IOException with the timeout duration")
    void executeSyftCommand_timeoutThrows() {
        SbomGenerator generator = new SbomGenerator(config) {
            @Override
            ProcessResult runProcess(List<String> command) {
                return new ProcessResult(-1, "", "", true);
            }
        };

        assertThatThrownBy(() -> generator.executeSyftCommand("syft", tempDir.toString()))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("timed out")
                .hasMessageContaining(String.valueOf(config.getTimeoutSeconds()));
    }

    @Test
    @DisplayName("non-zero exit code produces IOException with the code")
    void executeSyftCommand_nonZeroExitThrows() {
        SbomGenerator generator = new SbomGenerator(config) {
            @Override
            ProcessResult runProcess(List<String> command) {
                return new ProcessResult(2, "", "boom", false);
            }
        };

        assertThatThrownBy(() -> generator.executeSyftCommand("syft", tempDir.toString()))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("code 2");
    }

    @Test
    @DisplayName("live Syft run (gated by SYFT_LIVE=true)")
    @EnabledIfEnvironmentVariable(named = "SYFT_LIVE", matches = "true")
    void generateSbom_liveSyft() throws IOException {
        SbomGenerator generator = new SbomGenerator(config);

        List<Dependency> deps = generator.generateSbom(System.getProperty("user.dir"));

        assertThat(deps).isNotNull();
    }
}
