FROM golang:1.24-alpine AS builder
WORKDIR /build
COPY main.go .
RUN CGO_ENABLED=0 go build -o /ext-ech main.go

FROM alpine:3.20
RUN apk add --no-cache iproute2 bash
COPY --from=builder /ext-ech /usr/local/bin/ext-ech
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/ext-ech /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
