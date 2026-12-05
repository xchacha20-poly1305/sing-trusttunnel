FROM debian:bookworm-slim

ARG TARGETARCH
ARG TTC_VERSION=1.3.0
ARG TTC_RELEASE_BASE_URL="https://github.com/TrustTunnel/TrustTunnelClient/releases/download"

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
    release_file="trusttunnel_client-v${TTC_VERSION}-linux-${tt_arch}.tar.gz"; \
    curl -fsSL "${TTC_RELEASE_BASE_URL}/v${TTC_VERSION}/${release_file}" -o /tmp/release.tar.gz; \
    mkdir -p /tmp/release; \
    tar -xzf /tmp/release.tar.gz -C /tmp/release; \
    install -m 0755 /tmp/release/*/trusttunnel_client /usr/local/bin/trusttunnel_client; \
    rm -rf /tmp/release /tmp/release.tar.gz; \
    /usr/local/bin/trusttunnel_client --version

ENTRYPOINT ["/usr/local/bin/trusttunnel_client"]
