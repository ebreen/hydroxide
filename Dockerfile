FROM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hydroxide ./cmd/hydroxide

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
	&& addgroup -S hydroxide \
	&& adduser -S -G hydroxide -h /home/hydroxide hydroxide \
	&& mkdir -p /home/hydroxide/.config/hydroxide \
	&& chown -R hydroxide:hydroxide /home/hydroxide

COPY --from=builder /out/hydroxide /usr/local/bin/hydroxide

USER hydroxide
WORKDIR /home/hydroxide

EXPOSE 1025 1143 8080

ENTRYPOINT ["/usr/local/bin/hydroxide"]
CMD ["serve"]
