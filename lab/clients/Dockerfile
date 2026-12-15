FROM golang:1.24-alpine AS go-builder
WORKDIR /build
COPY go-client.go ech-client.go ./
RUN CGO_ENABLED=0 go build -o /go-client go-client.go && \
    CGO_ENABLED=0 go build -o /ech-client ech-client.go

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget python3 python3-requests openssl \
      chromium iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /go-client /usr/local/bin/go-client
COPY --from=go-builder /ech-client /usr/local/bin/ech-client
COPY tls_profile_client.py /usr/local/bin/tls_profile_client.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod +x /usr/local/bin/go-client /usr/local/bin/ech-client \
    /usr/local/bin/tls_profile_client.py /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
