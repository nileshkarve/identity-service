FROM maven:3.9-eclipse-temurin-21-alpine AS builder
WORKDIR /workspace
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B package -DskipTests
RUN java -Djarmode=tools -jar target/identity-service-*.jar list-layers \
    && java -Djarmode=tools -jar target/identity-service-*.jar extract --layers --destination extracted

FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S savannah && adduser -S -G savannah savannah
WORKDIR /app
COPY --from=builder --chown=savannah:savannah /workspace/extracted/dependencies/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/spring-boot-loader/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/snapshot-dependencies/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/application/ ./
COPY --from=builder --chown=savannah:savannah /workspace/target/identity-service-*.jar ./identity-service.jar
USER savannah
EXPOSE 8081
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70.0 -Djava.security.egd=file:/dev/./urandom"
ENTRYPOINT ["java", "-jar", "identity-service.jar"]
