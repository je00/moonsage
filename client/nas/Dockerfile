FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
ARG TARGETARCH
RUN apk add --no-cache ca-certificates curl jq
WORKDIR /src/client
COPY client/go.mod client/go.sum ./
RUN go mod download
COPY client/ ./
COPY management/binaries/wstunnel-linux-*.json /pins/
RUN set -eu; \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -o /out/ ./cmd/moonsaged ./cmd/moonsage; \
    pin="/pins/wstunnel-linux-$TARGETARCH.json"; \
    curl -fsSL "$(jq -er .archive_url "$pin")" -o /tmp/wstunnel.tar.gz; \
    printf '%s  %s\n' "$(jq -er .archive_sha256 "$pin")" /tmp/wstunnel.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/wstunnel.tar.gz -C /out wstunnel; \
    printf '%s  %s\n' "$(jq -er .binary_sha256 "$pin")" /out/wstunnel | sha256sum -c -

FROM alpine:3.22
RUN apk add --no-cache iproute2 ca-certificates tzdata iputils-ping
COPY --from=build --chmod=755 /out/moonsaged /usr/local/sbin/moonsaged
COPY --from=build --chmod=755 /out/moonsage /usr/local/bin/moonsage
COPY --from=build --chmod=755 /out/wstunnel /usr/local/lib/moonsage/wstunnel
COPY --chmod=755 client/nas/entrypoint.sh /usr/local/lib/moonsage/entrypoint.sh
ENTRYPOINT ["/usr/local/lib/moonsage/entrypoint.sh"]
