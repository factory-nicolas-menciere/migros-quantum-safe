# Java 27 or later: its TLS stack offers the hybrid X25519MLKEM768 key exchange by default
FROM eclipse-temurin:27.0.1.1_4-jdk-resolute
RUN apt-get update && apt-get install -y --no-install-recommends netcat-openbsd && rm -rf /var/lib/apt/lists/*
COPY target/*-with-dependencies.jar /app.jar
COPY crypto_config.ini /
ENTRYPOINT java -jar /app.jar