FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
ARG TARGETOS=linux
ARG TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
COPY web/ ./web/
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ixir-mail-manager . \
    && mkdir -p /out/data

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/etumen/ixir-mail-manager" \
      org.opencontainers.image.licenses="AGPL-3.0-only" org.opencontainers.image.version="v0.10.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ixir-mail-manager /ixir-mail-manager
COPY --from=build --chown=65532:65532 /out/data /data
COPY LICENSE /LICENSE
USER 65532:65532
ENV IXIR_LISTEN=0.0.0.0:8080 IXIR_DB=/data/ixir.db
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/ixir-mail-manager"]
