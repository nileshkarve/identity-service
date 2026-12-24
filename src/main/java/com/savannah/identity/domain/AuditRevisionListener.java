package com.savannah.identity.domain;
import com.savannah.identity.security.IdentityUserDetails;
import java.util.UUID;
import org.hibernate.envers.RevisionListener;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
public class AuditRevisionListener implements RevisionListener {
    @Override public void newRevision(Object entity) {
        ActorType type=ActorType.SYSTEM; UUID userId=null; String reference=MDC.get("correlationId");
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        if(auth!=null && auth.isAuthenticated() && auth.getPrincipal() instanceof IdentityUserDetails details) {
            type=ActorType.USER; userId=details.userId();
        }
        ((RevInfoEntity)entity).setActor(type,userId,reference);
    }
}
