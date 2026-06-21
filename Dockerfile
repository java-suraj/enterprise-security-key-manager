FROM eclipse-temurin:21-jre-alpine

WORKDIR /app

COPY target/enterprise-security-key-manager-*.jar app.jar

EXPOSE 8080

# Run as non-root user for better security
RUN addgroup -S spring && adduser -S spring -G spring
USER spring:spring

ENTRYPOINT ["java", "-jar", "app.jar"]
