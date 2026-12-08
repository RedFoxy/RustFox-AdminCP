# hbbs (RustDesk ID/rendezvous server) built from the official sources plus the RustFox patches.
# Build it with hbbs/build.sh, which fills in HBBS_VERSION from hbbs/UPSTREAM_VERSION.
ARG RUST_VERSION=1.90

FROM rust:${RUST_VERSION}-bookworm AS build
ARG HBBS_VERSION
RUN test -n "$HBBS_VERSION" || { echo "HBBS_VERSION is missing" >&2; exit 1; }
RUN git clone --quiet --depth 1 --branch "$HBBS_VERSION" --recurse-submodules --shallow-submodules \
      https://github.com/rustdesk/rustdesk-server.git /src
WORKDIR /src
COPY patches/ /patches/
RUN for p in /patches/*.patch; do echo "applying $p"; git apply "$p" || exit 1; done
RUN cargo build --release --locked --bin hbbs

FROM debian:bookworm-slim
ARG HBBS_VERSION
ARG PATCH_ID=unknown
LABEL org.opencontainers.image.title="rustfox-hbbs" \
      org.opencontainers.image.description="RustDesk hbbs with the RustFox TCP key exchange patch" \
      org.opencontainers.image.version="${HBBS_VERSION}" \
      org.opencontainers.image.source="https://github.com/RedFoxy/RustFox-AdminCP" \
      it.redfoxy.rustfox.patch-id="${PATCH_ID}"
COPY --from=build /src/target/release/hbbs /usr/bin/hbbs
ENV HOME=/root
WORKDIR /root
CMD ["hbbs"]
