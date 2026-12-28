FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    RPP_HOST=0.0.0.0 \
    RPP_PORT=8765 \
    RPP_GATEWAY_LISTEN_HOST=0.0.0.0

WORKDIR /app

# Install runtime dependencies (curl + gzip for fetching linux-amd64 mihomo binary, tzdata for local time)
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gzip tzdata \
    && pip install --no-cache-dir pyyaml \
    && rm -rf /var/lib/apt/lists/*

# Install official MetaCubeX/mihomo linux-amd64-compatible binary (works on older CPUs without AVX2/v3)
ARG MIHOMO_VERSION=v1.19.35
RUN curl -fsSL "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz" -o /tmp/mihomo.gz \
    && gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo \
    && chmod +x /usr/local/bin/mihomo \
    && rm -f /tmp/mihomo.gz

COPY main.py sources.toml ./
COPY proxy_pool ./proxy_pool
COPY web ./web

RUN mkdir -p /app/data/exports /app/data/mihomo /app/data/bin

EXPOSE 8765 18080-18090

CMD ["python", "main.py", "--no-browser", "--host", "0.0.0.0", "--port", "8765"]
