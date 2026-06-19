# Spring Boot Scaffold Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the initial Java 21 Spring Boot CLI scaffold for `supply-chain-security-ops`.

**Architecture:** The project is a Maven-based Spring Boot CLI. Picocli owns command parsing; Spring owns dependency injection and application lifecycle.

**Tech Stack:** Java 21, Spring Boot 3.3.x, Maven, Picocli, H2, Spring Data JPA, WebClient, PDFBox, Gson, JUnit 5.

## Global Constraints

- Project root is `SBOM/supply-chain-security-ops`.
- Git branch is `develop`, not `main`.
- Maven artifactId is `supply-chain-security-ops`.
- Base package is `com.scso`.
- Keep initial implementation as a scaffold with compiling stubs.

---

### Task 1: Project Metadata And Configuration

**Files:**
- Create: `pom.xml`
- Create: `.gitignore`
- Create: `README.md`
- Create: `src/main/resources/application.yml`
- Create: `src/main/resources/schema.sql`

**Interfaces:**
- Produces a buildable Maven project and runtime configuration for later Java code.

- [x] **Step 1: Create Maven metadata with Spring Boot 3.3.x and Java 21**
- [x] **Step 2: Create runtime configuration for CLI mode, H2, and SQL init**
- [x] **Step 3: Create schema for scan history**
- [x] **Step 4: Create README and ignore rules**

### Task 2: CLI Entry Point

**Files:**
- Create: `src/test/java/com/scso/cli/ScanCommandTest.java`
- Create: `src/main/java/com/scso/SupplyChainSecurityOpsApplication.java`
- Create: `src/main/java/com/scso/cli/ScsoCommand.java`
- Create: `src/main/java/com/scso/cli/ScanCommand.java`
- Create: `src/main/java/com/scso/cli/ReportCommand.java`

**Interfaces:**
- Produces Picocli commands `scan` and `report`.
- `ScanCommand` accepts `target`, `--output`, and `--format`.

- [x] **Step 1: Write failing command behavior test**
- [x] **Step 2: Run test and verify it fails because command code is absent**
- [x] **Step 3: Implement application and command classes**
- [x] **Step 4: Run tests and verify command behavior passes**

### Task 3: Module Skeletons

**Files:**
- Create: scanner, vulnerability, reporting, repository, and utility classes under `src/main/java/com/scso`.
- Create: examples and output directories.

**Interfaces:**
- Produces compiling module boundaries for future SBOM, vulnerability, reporting, and persistence work.

- [x] **Step 1: Create focused service placeholders**
- [x] **Step 2: Create JPA scan entity and repository**
- [x] **Step 3: Add `.gitkeep` files for empty directories**
- [x] **Step 4: Run full test/package validation**
