package com.savannah.identity.entity;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import java.util.UUID;
import org.hibernate.envers.RevisionListener;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
public class AuditRevisionListener implements RevisionListener {
    @Override public void newRevision(Object entity) {
        ActorType type=ActorType.SYSTEM;
         UUID userId=null;
        String reference=MDC.get("correlationId");
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        UUID authenticatedUserId = AuthenticatedIdentityResolver.userId(auth);
        if (authenticatedUserId != null) {
            type=ActorType.USER;
            userId=authenticatedUserId;
        }
        ((RevInfoEntity)entity).setActor(type,userId,reference);
    }
}
