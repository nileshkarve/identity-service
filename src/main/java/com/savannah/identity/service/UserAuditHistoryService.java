package com.savannah.identity.service;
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
    public List<RevisionView> findUserHistory(UUID userId);
    public record RevisionView(Long revision,Instant occurredAt,String actorType,UUID actorUserId,String actorReference) {}
}
