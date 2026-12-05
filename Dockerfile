FROM golang:1.27-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o mcpx ./cmd/mcpx

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 65532 mcpx
COPY --from=builder /app/mcpx /usr/local/bin/mcpx
COPY mcpx.yaml /etc/mcpx/mcpx.yaml

USER 65532
EXPOSE 8080
ENTRYPOINT ["mcpx"]
CMD ["-c", "/etc/mcpx/mcpx.yaml"]
