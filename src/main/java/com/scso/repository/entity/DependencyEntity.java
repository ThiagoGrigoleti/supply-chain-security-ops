package com.scso.repository.entity;

import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

/**
 * A dependency discovered during a scan (e.g. log4j-core 2.14.0).
 * Belongs to exactly one {@link ScanEntity}.
 */
@Entity
@Table(
        name = "dependencies",
        indexes = {
                @Index(name = "idx_dependencies_scan", columnList = "scan_id"),
                @Index(name = "idx_dependencies_name_version", columnList = "name, version")
        })
public class DependencyEntity {

    @Id
    @Column(columnDefinition = "UUID")
    private UUID id = UUID.randomUUID();

    @ManyToOne
    @JoinColumn(name = "scan_id", nullable = false)
    private ScanEntity scan;

    @Column(nullable = false, length = 500)
    private String name;

    @Column(nullable = false, length = 100)
    private String version;

    /** MAVEN, NPM, COMPOSER. */
    @Column(name = "project_type", length = 50)
    private String projectType;

    /** compile, test, dev, production, etc. Nullable. */
    @Column(length = 50)
    private String scope;

    @Column(name = "discovered_at")
    private LocalDateTime discoveredAt = LocalDateTime.now();

    protected DependencyEntity() {
    }

    public DependencyEntity(String name, String version, String projectType, String scope) {
        this.name = name;
        this.version = version;
        this.projectType = projectType;
        this.scope = scope;
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public ScanEntity getScan() {
        return scan;
    }

    public void setScan(ScanEntity scan) {
        this.scan = scan;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getProjectType() {
        return projectType;
    }

    public void setProjectType(String projectType) {
        this.projectType = projectType;
    }

    public String getScope() {
        return scope;
    }

    public void setScope(String scope) {
        this.scope = scope;
    }

    public LocalDateTime getDiscoveredAt() {
        return discoveredAt;
    }

    public void setDiscoveredAt(LocalDateTime discoveredAt) {
        this.discoveredAt = discoveredAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof DependencyEntity other)) {
            return false;
        }
        return Objects.equals(id, other.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
}
