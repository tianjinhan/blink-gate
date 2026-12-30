# syntax=docker/dockerfile:1
# Canonical container image for blink-gate (used by .github/workflows/image.yml
# to publish ghcr.io/tianjinhan/blink-gate).
# Local build from the repository root:
#   docker build -t blink-gate:local .
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY builtins ./builtins

# BuildKit supplies TARGETOS/TARGETARCH per requested platform. The build stage
# runs natively on BUILDPLATFORM and cross-compiles (CGO_ENABLED=0), so
# multi-arch builds do not need QEMU emulation.
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/blink ./cmd/blink

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="blink-gate" \
      org.opencontainers.image.description="Reads a policy and lets each request in, sends it to a challenge, or turns it away." \
      org.opencontainers.image.source="https://github.com/tianjinhan/blink-gate" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/blink /usr/local/bin/blink
USER 65532:65532
EXPOSE 9100
ENTRYPOINT ["/usr/local/bin/blink"]
CMD ["-h"]
