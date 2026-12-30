# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -t blink-gate:local -f examples/docker/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" -o /out/blink ./cmd/blink

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/blink /usr/local/bin/blink
USER 65532:65532

EXPOSE 9100
ENTRYPOINT ["/usr/local/bin/blink"]
CMD ["-h"]
