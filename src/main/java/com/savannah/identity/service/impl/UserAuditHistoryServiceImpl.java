package com.savannah.identity.service.impl;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.service.*;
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
@Service
@RequiredArgsConstructor
public class UserAuditHistoryServiceImpl implements UserAuditHistoryService {
    private final EntityManager entityManager;
    
    @Transactional(readOnly=true)
    public List<RevisionView> findUserHistory(UUID userId) {
        AuditReader reader=AuditReaderFactory.get(entityManager);
        List<Number> revisionNumbers = reader.getRevisions(IdentityUser.class,userId);
        Map<Number, RevInfoEntity> revisions = reader.findRevisions(RevInfoEntity.class, Set.copyOf(revisionNumbers));
        return revisionNumbers.stream()
            .map(revisions::get)
            .map(revision -> new RevisionView(revision.getRevision(),Instant.ofEpochMilli(revision.getRevisionTimestamp()),
                revision.getActorType().name(),revision.getActorUserId(),revision.getActorReference()))
            .toList();
    }

}
