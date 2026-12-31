package com.savannah.identity.service;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.entity.RevInfoEntity;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.util.UUID;
import org.hibernate.envers.AuditReader;
import org.hibernate.envers.AuditReaderFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface UserAuditHistoryService {
    public Page<RevisionView> findUserHistory(UUID userId, Pageable pageable);
    public record RevisionView(Long revision,Instant occurredAt,String actorType,UUID actorUserId,String actorReference) {}
}
