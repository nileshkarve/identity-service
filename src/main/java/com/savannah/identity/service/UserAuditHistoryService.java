package com.savannah.identity.service;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.domain.RevInfoEntity;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.hibernate.envers.AuditReader;
import org.hibernate.envers.AuditReaderFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class UserAuditHistoryService {
    private final EntityManager entityManager;
    public UserAuditHistoryService(EntityManager entityManager) { this.entityManager=entityManager; }
    @Transactional(readOnly=true)
    public List<RevisionView> findUserHistory(UUID userId) {
        AuditReader reader=AuditReaderFactory.get(entityManager);
        return reader.getRevisions(IdentityUser.class,userId).stream()
            .map(number -> reader.findRevision(RevInfoEntity.class,number))
            .map(revision -> new RevisionView(revision.getRevision(),Instant.ofEpochMilli(revision.getRevisionTimestamp()),
                revision.getActorType().name(),revision.getActorUserId(),revision.getActorReference()))
            .toList();
    }
    public record RevisionView(Long revision,Instant occurredAt,String actorType,UUID actorUserId,String actorReference) {}
}
