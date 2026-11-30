FROM eclipse-temurin:21-jdk
WORKDIR /opt/order-service
COPY target/order.jar app.jar
USER root
EXPOSE 8080 5005
ENTRYPOINT ["java", "-jar", "app.jar"]

