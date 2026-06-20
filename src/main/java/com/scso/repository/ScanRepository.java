package com.scso.repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.scso.repository.entity.ScanEntity;

@Repository
public interface ScanRepository extends JpaRepository<ScanEntity, UUID> {

    List<ScanEntity> findByProjectPathOrderByCreatedAtDesc(String projectPath);

    List<ScanEntity> findByScanStatusAndCreatedAtAfter(String status, LocalDateTime after);

    List<ScanEntity> findByProjectTypeOrderByCreatedAtDesc(String projectType);
}
