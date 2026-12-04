# syntax=docker/dockerfile:1
FROM rust:1.100-bookworm AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM eclipse-temurin:21-jre-jammy

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system sma \
    && useradd --system --gid sma --home-dir /app sma \
    && mkdir -p /app /data \
    && chown -R sma:sma /app /data

COPY --from=build /src/target/release/sma-launcher /usr/local/bin/sma-launcher

USER sma
WORKDIR /app

EXPOSE 8080 8443
VOLUME ["/data"]

ENTRYPOINT ["sma-launcher"]
CMD ["--listen", "0.0.0.0:8080", "--state", "/data/launcher.db", "--artifacts", "/data/artifacts", "--logs", "/data/logs"]
