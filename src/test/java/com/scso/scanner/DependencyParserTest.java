package com.scso.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.scso.util.Dependency;
import com.scso.util.ProjectType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DependencyParserTest {

    private final DependencyParser parser = new DependencyParser();

    @Test
    void parseMavenProjectExtractsDependenciesAndScopes() {
        List<Dependency> dependencies = parser.parse("examples/sample-java-project");

        assertThat(dependencies).containsExactly(
                new Dependency("org.apache.logging.log4j:log4j-core", "2.14.0", ProjectType.MAVEN, "compile"),
                new Dependency("junit:junit", "4.13.2", ProjectType.MAVEN, "test"));
    }

    @Test
    void parseNpmProjectPrefersPackageLockAndMarksDevDependencies() {
        List<Dependency> dependencies = parser.parse("examples/sample-node-project");

        assertThat(dependencies).containsExactlyInAnyOrder(
                new Dependency("axios", "1.6.2", ProjectType.NPM, "production"),
                new Dependency("jest", "29.0.0", ProjectType.NPM, "dev"));
    }

    @Test
    void parseComposerProjectPrefersComposerLockAndMarksDevDependencies() {
        List<Dependency> dependencies = parser.parse("examples/sample-php-project");

        assertThat(dependencies).containsExactlyInAnyOrder(
                new Dependency("symfony/console", "v6.0.0", ProjectType.COMPOSER, "production"),
                new Dependency("phpunit/phpunit", "11.0.0", ProjectType.COMPOSER, "dev"));
    }

    @Test
    void detectsProjectTypeForProjectDirectoriesAndManifestFiles() {
        assertThat(parser.detectProjectType("examples/sample-java-project")).isEqualTo(ProjectType.MAVEN);
        assertThat(parser.detectProjectType("examples/sample-node-project/package-lock.json")).isEqualTo(ProjectType.NPM);
        assertThat(parser.detectProjectType("examples/sample-php-project/composer.lock")).isEqualTo(ProjectType.COMPOSER);
    }

    @Test
    void parseNonexistentPathThrowsIllegalArgumentException() {
        assertThatThrownBy(() -> parser.parse("examples/does-not-exist"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("does not exist");
    }

    @Test
    void parseUnknownProjectTypeThrowsIllegalArgumentException(@TempDir Path tempDir) {
        assertThatThrownBy(() -> parser.parse(tempDir.toString()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Could not detect project type");
    }

    @Test
    void parseMalformedXmlThrowsRuntimeException(@TempDir Path tempDir) throws IOException {
        Files.writeString(tempDir.resolve("pom.xml"), "<project><dependencies>");

        PrintStream originalErr = System.err;
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        System.setErr(new PrintStream(stderr));
        try {
            assertThatThrownBy(() -> parser.parse(tempDir.toString()))
                    .isInstanceOf(RuntimeException.class)
                    .hasMessageContaining("Failed to parse Maven");
        } finally {
            System.setErr(originalErr);
        }

        assertThat(stderr.toString()).doesNotContain("Fatal Error");
    }
}
