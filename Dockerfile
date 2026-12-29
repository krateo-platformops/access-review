# Build environment
# -----------------
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS builder
LABEL stage=builder

ARG DEBIAN_FRONTEND=noninteractive

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y ca-certificates openssl git tzdata && \
  update-ca-certificates && \
  rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

COPY main.go main.go
COPY apis/ apis/
COPY internal/ internal/

# Build
# VERSION is what --version prints and the service.version of every audit record; the release passes its tag.
ARG VERSION=dev
RUN CGO_ENABLED=0 GO111MODULE=on go build -a -ldflags "-X main.build=${VERSION}" -o /bin/manager main.go && \
    strip /bin/manager

# Deployment environment
# ----------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

COPY --from=builder /bin/manager /bin/manager

ARG METRICS_PORT
EXPOSE ${METRICS_PORT}

# Numeric, not the distroless name "nonroot": with runAsNonRoot the kubelet can only verify
# a numeric UID, and refuses a named user ("image has non-numeric user (nonroot)").
USER 65532:65532

ENTRYPOINT ["/bin/manager"]
