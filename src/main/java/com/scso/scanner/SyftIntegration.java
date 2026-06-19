package com.scso.scanner;

import java.nio.file.Path;
import java.util.List;

import org.springframework.stereotype.Service;

@Service
public class SyftIntegration {

    public List<String> buildCommand(Path projectPath, Path outputPath) {
        return List.of(
                "syft",
                projectPath.toString(),
                "-o",
                "cyclonedx-json=" + outputPath);
    }
}
