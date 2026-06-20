package com.scso.repository;

import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.scso.repository.entity.DependencyEntity;

@Repository
public interface DependencyRepository extends JpaRepository<DependencyEntity, UUID> {

    List<DependencyEntity> findByScanId(UUID scanId);

    List<DependencyEntity> findByNameAndVersion(String name, String version);
}
