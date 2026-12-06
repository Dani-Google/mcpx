FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o mcpx ./cmd/mcpx

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 65532 mcpx
COPY --from=builder /app/mcpx /usr/local/bin/mcpx
COPY mcpx.yaml /etc/mcpx/mcpx.yaml

USER 65532
EXPOSE 8080
ENTRYPOINT ["mcpx"]
CMD ["-c", "/etc/mcpx/mcpx.yaml"]
