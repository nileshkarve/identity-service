package com.savannah.identity.service;
import com.savannah.identity.entity.*;
import java.util.UUID;

public interface SecurityAuditService {
    public void recordSystem(AuditEventType type,AuditOutcome outcome,UUID userId,UUID accountId,UUID appId,String metadata);
    public void recordCurrent(AuditEventType type,AuditOutcome outcome,UUID accountId,UUID appId,String metadata);

}
