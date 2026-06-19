# Spring Boot Scaffold Design

## Goal

Create the initial `supply-chain-security-ops` Maven project under the `SBOM` workspace. The project starts as a Java 21 Spring Boot CLI for SBOM generation, vulnerability lookup, reporting, and scan history.

## Architecture

`SBOM` remains the local workspace. `SBOM/supply-chain-security-ops` is the Maven project root and Git repository root on branch `develop`.

The CLI entrypoint is a Spring Boot application that delegates command parsing to Picocli. The initial commands are `scan` and `report`, with the package structure prepared for scanner, vulnerability, reporting, repository, and utility modules.

## Components

- `cli`: Picocli commands and the root command.
- `scanner`: SBOM and dependency parsing service placeholders.
- `vulnerability`: fetcher and aggregation service placeholders for NVD, GitHub Advisory, and OSV.
- `reporting`: Markdown, PDF, and JSON reporter placeholders.
- `repository`: JPA entity and repository for scan history.
- `util`: application configuration and logging helpers.

## Data Flow

The initial `scan` command accepts a local path or GitHub URL, an output directory, and a report format. In this scaffold phase it prints the resolved command input and returns exit code `0`; implementation modules are present but intentionally minimal.

## Error Handling

Picocli handles command syntax errors and help output. Future scanner and vulnerability modules should return typed results or throw narrow exceptions rather than exiting directly.

## Testing

The scaffold includes JUnit tests for command behavior and Spring context startup. Validation requires a Java 21 runtime and Maven-compatible build execution.
