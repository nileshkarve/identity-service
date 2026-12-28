package com.savannah.identity.repository;
import com.savannah.identity.entity.IdentityAuditEvent;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface IdentityAuditEventRepository extends JpaRepository<IdentityAuditEvent,UUID> {}
