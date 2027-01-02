package com.savannah.identity.service;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.time.Instant;
import java.util.UUID;

public interface UserAuditHistoryService {
    public Page<RevisionView> findUserHistory(UUID userId, Pageable pageable);
    public record RevisionView(Long revision,Instant occurredAt,String actorType,UUID actorUserId,String actorReference) {}
}
