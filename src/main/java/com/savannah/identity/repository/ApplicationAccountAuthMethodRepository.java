package com.savannah.identity.repository;
import com.savannah.identity.entity.ApplicationAccountStatus;

import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import java.util.Optional;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import com.savannah.identity.entity.EntityStatus;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
public interface ApplicationAccountAuthMethodRepository extends JpaRepository<ApplicationAccountAuthMethod,UUID> {
    Optional<ApplicationAccountAuthMethod> findByApplicationAccountIdAndMethodType(UUID accountId,String methodType);
    @Query("select count(m) > 0 from ApplicationAccountAuthMethod m, ApplicationAccount a where m.applicationAccountId = a.id and a.identityUserId = :userId and a.status = ApplicationAccountStatus.ACTIVE and m.methodType = 'PASSWORD' and m.status = EntityStatus.ACTIVE")
    boolean hasActivePasswordAccount(@Param("userId") UUID userId);
    @Query("select m.methodType from ApplicationAccountAuthMethod m where m.applicationAccountId = :accountId and m.status = :status")
    List<String> findMethodTypesByApplicationAccountIdAndStatus(@Param("accountId") UUID accountId, @Param("status") EntityStatus status);
}
