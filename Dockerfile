# syntax=docker/dockerfile:1.7
#
# Images for the L1 services. One build stage, one runtime target per binary:
#
#   docker build --ssh default --target directory -t mcd-directory .
#   docker build --ssh default --target builder -t mcd-builder .
#
# `--ssh` forwards an agent that can read NodleCode/trust-relay, a private git dependency of the
# directory. Cargo resolves the whole workspace, so every target needs it. CI forwards the
# read-only deploy key. Nothing in the image carries the key or the source.

FROM rust:1.96-slim-bookworm AS base
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake git openssh-client \
    && rm -rf /var/lib/apt/lists/*
# Pin github.com's host key rather than trusting on first use.
RUN mkdir -p -m 0700 /root/.ssh \
    && echo "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" \
       > /root/.ssh/known_hosts \
    && git config --global url."ssh://git@github.com/NodleCode/trust-relay".insteadOf "https://github.com/NodleCode/trust-relay"
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE ./
COPY .cargo .cargo
COPY crates crates
COPY builder builder
COPY directory directory
COPY harness/sim harness/sim

FROM base AS build-directory
RUN --mount=type=ssh \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p mcd-directory \
    && cp target/release/mcd-directory /out

# distroless/cc: glibc and CA certificates, no shell, uid 65532.
FROM gcr.io/distroless/cc-debian12:nonroot AS directory
COPY --from=build-directory /out /usr/local/bin/mcd-directory
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mcd-directory"]

FROM base AS build-builder
RUN --mount=type=ssh \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p mcd-builder \
    && cp target/release/mcd-builder /out

# A Cloud Run job. `publish` reads its configuration from the environment.
FROM gcr.io/distroless/cc-debian12:nonroot AS builder
COPY --from=build-builder /out /usr/local/bin/mcd-builder
ENTRYPOINT ["/usr/local/bin/mcd-builder"]
CMD ["publish"]
