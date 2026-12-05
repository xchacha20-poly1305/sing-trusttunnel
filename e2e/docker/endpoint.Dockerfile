FROM debian:bookworm-slim

ARG TARGETARCH
ARG TT_VERSION=1.3.1
ARG TT_RELEASE_BASE_URL="https://github.com/TrustTunnel/TrustTunnel/releases/download"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl tar && \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    arch="${TARGETARCH:-}"; \
    if [ -z "$arch" ]; then \
        case "$(uname -m)" in \
            x86_64|amd64) arch="amd64" ;; \
            aarch64|arm64) arch="arm64" ;; \
            *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
        esac; \
    fi; \
    case "$arch" in \
        amd64) tt_arch="x86_64" ;; \
        arm64) tt_arch="aarch64" ;; \
        *) echo "Unsupported TARGETARCH: $arch" >&2; exit 1 ;; \
    esac; \
    release_file="trusttunnel-v${TT_VERSION}-linux-${tt_arch}.tar.gz"; \
    curl -fsSL "${TT_RELEASE_BASE_URL}/v${TT_VERSION}/${release_file}" -o /tmp/release.tar.gz; \
    mkdir -p /tmp/release; \
    tar -xzf /tmp/release.tar.gz -C /tmp/release; \
    install -m 0755 /tmp/release/*/trusttunnel_endpoint /usr/local/bin/trusttunnel_endpoint; \
    rm -rf /tmp/release /tmp/release.tar.gz; \
    /usr/local/bin/trusttunnel_endpoint --version

ENTRYPOINT ["/usr/local/bin/trusttunnel_endpoint"]
