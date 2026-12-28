# syntax=docker/dockerfile:1

# ---- Stage 1: Build React + Vite WebUI ----
FROM node:22-alpine AS web-builder

WORKDIR /web

COPY web/package.json web/package-lock.json ./
RUN npm ci

COPY web/ ./
RUN npm run build

# ---- Stage 2: Build static Go binary (with embedded Mihomo v1.19 + pure-Go SQLite) ----
FROM golang:1.26-alpine AS go-builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/anbo-alert \
    ./cmd/server

# ---- Stage 3: Minimal single-container runtime image ----
FROM alpine:3.21

RUN apk add --no-cache \
      ca-certificates \
      tzdata \
      curl \
      sqlite \
    && addgroup -g 10001 -S anbo \
    && adduser -u 10001 -S -G anbo -H -s /sbin/nologin anbo \
    && mkdir -p /data /app/web/dist \
    && chown -R anbo:anbo /data /app

COPY --from=go-builder /out/anbo-alert /usr/local/bin/anbo-alert
COPY --from=web-builder /web/dist /app/web/dist

ENV ANBO_DATA_DIR=/data \
    ANBO_DB_PATH=/data/anbo.db \
    ANBO_LISTEN_ADDR=:8080 \
    ANBO_STATIC_DIR=/app/web/dist \
    TZ=Asia/Shanghai

# Note on ICMP inside Docker/WSL2:
# Run with `cap_add: [NET_RAW]` and/or `sysctls: net.ipv4.ping_group_range="0 2147483647"`.
# If non-root ICMP is denied on Windows Docker Desktop WSL2, prefer TCP/HTTP probes.
USER anbo

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/anbo-alert"]
