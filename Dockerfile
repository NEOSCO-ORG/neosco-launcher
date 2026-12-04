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
    && groupadd --system neosco \
    && useradd --system --gid neosco --home-dir /app neosco \
    && mkdir -p /app /data \
    && chown -R neosco:neosco /app /data

COPY --from=build /src/target/release/neosco-launcher /usr/local/bin/neosco-launcher

USER neosco
WORKDIR /app

EXPOSE 8080 8443
VOLUME ["/data"]

ENTRYPOINT ["neosco-launcher"]
CMD ["--listen", "0.0.0.0:8080", "--state", "/data/launcher.db", "--artifacts", "/data/artifacts", "--logs", "/data/logs"]
