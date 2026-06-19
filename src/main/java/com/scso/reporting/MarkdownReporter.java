package com.scso.reporting;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.springframework.stereotype.Service;

@Service
public class MarkdownReporter {

    public Path write(Path outputDirectory, String title) throws IOException {
        Files.createDirectories(outputDirectory);
        Path reportPath = outputDirectory.resolve("report.md");
        Files.writeString(reportPath, "# " + title + System.lineSeparator());
        return reportPath;
    }
}
