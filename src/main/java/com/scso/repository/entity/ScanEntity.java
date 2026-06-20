package com.scso.repository.entity;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;

/**
 * A single scan run against a project. Root of the persistence aggregate:
 * owns its discovered dependencies and the vulnerabilities found for them.
 */
@Entity
@Table(
        name = "scans",
        indexes = {
                @Index(name = "idx_scans_status", columnList = "scan_status"),
                @Index(name = "idx_scans_created", columnList = "created_at")
        })
public class ScanEntity {

    @Id
    @Column(columnDefinition = "UUID")
    private UUID id = UUID.randomUUID();

    @Column(name = "project_path", nullable = false, length = 2048)
    private String projectPath;

    /** MAVEN, NPM, COMPOSER. */
    @Column(name = "project_type", length = 50)
    private String projectType;

    /** PENDING, SCANNING, COMPLETED, FAILED. */
    @Column(name = "scan_status", length = 50)
    private String scanStatus = "PENDING";

    @Column(name = "started_at")
    private LocalDateTime startedAt;

    @Column(name = "completed_at")
    private LocalDateTime completedAt;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "created_at")
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at")
    private LocalDateTime updatedAt = LocalDateTime.now();

    @OneToMany(mappedBy = "scan", cascade = CascadeType.ALL, orphanRemoval = true)
    private List<DependencyEntity> dependencies = new ArrayList<>();

    @OneToMany(mappedBy = "scan", cascade = CascadeType.ALL, orphanRemoval = true)
    private List<ScanVulnerabilityEntity> scanVulnerabilities = new ArrayList<>();

    protected ScanEntity() {
    }

    public ScanEntity(String projectPath, String projectType) {
        this.projectPath = projectPath;
        this.projectType = projectType;
    }

    /** Adds a dependency and keeps both sides of the relationship in sync. */
    public void addDependency(DependencyEntity dependency) {
        dependency.setScan(this);
        this.dependencies.add(dependency);
    }

    /** Adds a scan-vulnerability link and keeps both sides of the relationship in sync. */
    public void addScanVulnerability(ScanVulnerabilityEntity scanVulnerability) {
        scanVulnerability.setScan(this);
        this.scanVulnerabilities.add(scanVulnerability);
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getProjectPath() {
        return projectPath;
    }

    public void setProjectPath(String projectPath) {
        this.projectPath = projectPath;
    }

    public String getProjectType() {
        return projectType;
    }

    public void setProjectType(String projectType) {
        this.projectType = projectType;
    }

    public String getScanStatus() {
        return scanStatus;
    }

    public void setScanStatus(String scanStatus) {
        this.scanStatus = scanStatus;
    }

    public LocalDateTime getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(LocalDateTime startedAt) {
        this.startedAt = startedAt;
    }

    public LocalDateTime getCompletedAt() {
        return completedAt;
    }

    public void setCompletedAt(LocalDateTime completedAt) {
        this.completedAt = completedAt;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage) {
        this.errorMessage = errorMessage;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }

    public List<DependencyEntity> getDependencies() {
        return dependencies;
    }

    public void setDependencies(List<DependencyEntity> dependencies) {
        this.dependencies = dependencies;
    }

    public List<ScanVulnerabilityEntity> getScanVulnerabilities() {
        return scanVulnerabilities;
    }

    public void setScanVulnerabilities(List<ScanVulnerabilityEntity> scanVulnerabilities) {
        this.scanVulnerabilities = scanVulnerabilities;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ScanEntity other)) {
            return false;
        }
        return Objects.equals(id, other.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
}
