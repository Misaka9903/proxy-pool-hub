FROM python:3.11-slim

ARG TARGETARCH
ARG MIHOMO_VERSION=v1.19.35

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    RPP_HOST=0.0.0.0 \
    RPP_PORT=8765 \
    RPP_GATEWAY_LISTEN_HOST=0.0.0.0

WORKDIR /app

# Install runtime dependencies (curl + gzip for fetching mihomo binary, tzdata for local time)
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gzip tzdata \
    && pip install --no-cache-dir pyyaml \
    && rm -rf /var/lib/apt/lists/*

# Install official MetaCubeX/mihomo binary (amd64-compatible works on older CPUs without AVX2/v3)
RUN case "${TARGETARCH:-amd64}" in \
      amd64) ASSET="mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz" ;; \
      arm64) ASSET="mihomo-linux-arm64-${MIHOMO_VERSION}.gz" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${ASSET}" -o /tmp/mihomo.gz \
    && gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo \
    && chmod +x /usr/local/bin/mihomo \
    && rm -f /tmp/mihomo.gz \
    && test -s /usr/local/bin/mihomo && test -x /usr/local/bin/mihomo

COPY main.py sources.toml ./
COPY proxy_pool ./proxy_pool
COPY web ./web

RUN mkdir -p /app/data/exports /app/data/mihomo /app/data/bin

EXPOSE 8765 18080-18090

CMD ["python", "main.py", "--no-browser", "--host", "0.0.0.0", "--port", "8765"]
