# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -t blink-gate:local -f examples/docker/Dockerfile .
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/blink ./cmd/blink

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/blink /usr/local/bin/blink
EXPOSE 9100
ENTRYPOINT ["/usr/local/bin/blink"]
CMD ["-h"]
