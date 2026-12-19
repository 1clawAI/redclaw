# Self-host image for the RedClaw engine. Builds the CLI with the http-target
# feature so it can run `engage` against a live agent endpoint as well as `scan`
# and `demo`. See SELF-HOSTING.md. (The 1Claw hosted runner has its own image in
# the monorepo; this one is for running RedClaw yourself.)
FROM rust:1.95.0-slim-bookworm AS builder
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . /build/
RUN cargo build --release --locked -p redclaw-cli --features http-target \
 && strip target/release/redclaw

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/redclaw /usr/local/bin/redclaw
RUN useradd --uid 10001 --create-home redclaw
USER redclaw
WORKDIR /home/redclaw
ENTRYPOINT ["redclaw"]
CMD ["--help"]
