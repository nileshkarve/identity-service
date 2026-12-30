package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.Column;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.MappedSuperclass;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.UuidGenerator;
import org.hibernate.type.SqlTypes;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;
@MappedSuperclass
@EntityListeners(AuditingEntityListener.class)
@Getter
@NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public abstract class BaseEntity {
    @Id @GeneratedValue @UuidGenerator(style=UuidGenerator.Style.VERSION_7)
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="ID",nullable=false)
    @ToString.Include
    private UUID id;
    @CreatedDate @Column(name="CREATED_AT",nullable=false)
    private Instant createdAt;
    @LastModifiedDate @Column(name="UPDATED_AT",nullable=false)
    private Instant updatedAt;
}
