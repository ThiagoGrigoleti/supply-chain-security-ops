package com.scso.reporting;

import java.nio.file.Path;

import org.springframework.stereotype.Service;

@Service
public class PdfReporter {

    public Path reportPath(Path outputDirectory) {
        return outputDirectory.resolve("report.pdf");
    }
}
