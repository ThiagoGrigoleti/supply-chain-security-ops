# Supply Chain Security Ops

Java 21 + Spring Boot CLI for SBOM generation, vulnerability lookup, report generation, and scan history.

## Current Scope

- Accept a local project path or GitHub URL.
- Prepare CycloneDX/SBOM, vulnerability, reporting, and persistence modules.
- Provide initial Picocli commands for `scan` and `report`.

## Requirements

- Java 21+
- Maven 3.9+

## Build

```bash
mvn clean package
```

## Run

```bash
java -jar target/supply-chain-security-ops-0.1.0.jar scan --help
java -jar target/supply-chain-security-ops-0.1.0.jar scan ./examples/sample-java-project
```

## Project Layout

```text
src/main/java/com/scso
├── cli
├── reporting
├── repository
├── scanner
├── util
└── vulnerability
```
