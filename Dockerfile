# Stage 1: Build and extract Spring Boot 4 layered JAR
FROM maven:3.9-eclipse-temurin-21 AS builder
WORKDIR /workspace

COPY pom.xml .
RUN mvn -B dependency:go-offline

COPY src ./src
RUN mvn -B package -DskipTests \
    && cp target/identity-service-*.jar application.jar \
    && java -Djarmode=tools -jar application.jar extract --layers --destination extracted \
    && mkdir -p extracted/dependencies extracted/spring-boot-loader extracted/snapshot-dependencies extracted/application

# Stage 2: Minimal glibc-based Java 21 runtime (required for Cloud SQL Unix socket native lib)
FROM eclipse-temurin:21-jre
RUN groupadd --system savannah \
    && useradd --system --gid savannah --create-home savannah

WORKDIR /app
RUN mkdir -p /app/logs && chown -R savannah:savannah /app

COPY --from=builder --chown=savannah:savannah /workspace/extracted/dependencies/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/spring-boot-loader/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/snapshot-dependencies/ ./
COPY --from=builder --chown=savannah:savannah /workspace/extracted/application/ ./

USER savannah
EXPOSE 8080

ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70.0 -Djava.security.egd=file:/dev/./urandom"
ENTRYPOINT ["java", "-jar", "application.jar"]