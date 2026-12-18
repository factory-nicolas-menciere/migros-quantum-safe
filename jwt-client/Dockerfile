# Java 27 or later: its TLS stack offers the hybrid X25519MLKEM768 key exchange by default
FROM eclipse-temurin:27.0.1.1_4-jdk-resolute
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 curl && rm -rf /var/lib/apt/lists/*
COPY target/*-with-dependencies.jar /app.jar
ENTRYPOINT ip route add to 10.2.0.0/24 via 10.1.0.3 && java -jar /app.jar