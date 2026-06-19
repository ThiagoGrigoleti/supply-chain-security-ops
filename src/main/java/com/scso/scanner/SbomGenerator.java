package com.scso.scanner;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.springframework.stereotype.Service;

@Service
public class SbomGenerator {

    public Path generate(Path projectPath, Path outputDirectory) throws IOException {
        Files.createDirectories(outputDirectory);
        return outputDirectory.resolve("sbom.cyclonedx.json");
    }
}
