# floodd — Go 1.27, linux, CGO disabled, web UI embedded

ARG GO_VERSION=1.27

FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/floodd .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
 && mkdir -p /data
COPY --from=build /out/floodd /usr/local/bin/floodd
COPY docker/entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

WORKDIR /data
EXPOSE 8080

# No VOLUME instruction: Railway rejects it. Mount a volume at /data instead
# (Docker: a named volume; Railway: a service volume with mount path /data).
# Runs as root by design: raw methods (syn/ack/icmp) need CAP_NET_RAW.
# The default Docker capability set already includes NET_RAW.
ENTRYPOINT ["/docker-entrypoint.sh"]
