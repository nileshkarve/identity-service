package com.savannah.identity.repository;
import com.savannah.identity.entity.Application;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ApplicationRepository extends JpaRepository<Application,UUID> {
    Optional<Application> findByCode(String code);
}
