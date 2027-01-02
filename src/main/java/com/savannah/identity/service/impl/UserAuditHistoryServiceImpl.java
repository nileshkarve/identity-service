package com.savannah.identity.service.impl;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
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
    public Page<RevisionView> findUserHistory(UUID userId, Pageable pageable) {
        AuditReader reader = AuditReaderFactory.get(entityManager);
        List<Number> numbers = reader.getRevisions(IdentityUser.class, userId);
        long offset = pageable.isUnpaged() ? 0 : pageable.getOffset();
        if (offset >= numbers.size()) return new PageImpl<>(List.of(), pageable, numbers.size());
        int end = pageable.isUnpaged() ? numbers.size() : (int) Math.min(offset + (long) pageable.getPageSize(), numbers.size());
        List<Number> slice = numbers.subList((int) offset, end);
        Map<Number, RevInfoEntity> revisions = reader.findRevisions(RevInfoEntity.class, Set.copyOf(slice));
        List<RevisionView> content = slice.stream().map(revisions::get).map(this::view).toList();
        return new PageImpl<>(content, pageable, numbers.size());
    }

    private RevisionView view(RevInfoEntity revision) {
        return new RevisionView(revision.getRevision(), Instant.ofEpochMilli(revision.getRevisionTimestamp()),
                revision.getActorType().name(), revision.getActorUserId(), revision.getActorReference());
    }
}
