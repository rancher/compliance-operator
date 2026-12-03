# check=skip=InvalidDefaultArgInFrom
# Go builder image. Passed in by the Makefile from go.mod, so the toolchain
# version is never hardcoded here.
ARG GO_CONTAINER_IMAGE

# Image that provides cross compilation tooling.
FROM --platform=$BUILDPLATFORM rancher/mirrored-tonistiigi-xx:1.6.1 AS xx

# Minimal BCI base image, as recommended by RFD 0070.
FROM registry.suse.com/bci/bci-nano:16.0 AS base

# Besides the binary, the final image only adds a nobody user/group entry,
# so that the UID it runs as (65534) resolves to a named user, as in other
# BCI images. bci-nano does not define it and has no shell to add it, so
# the files are prepared here.
FROM --platform=$BUILDPLATFORM registry.suse.com/bci/bci-base:16.0 AS user-setup
COPY --from=base /etc/group /final/etc/group
RUN echo "nobody:x:65534:" >> /final/etc/group && \
    install -dv -m 0755 /final/var/lib/nobody

# Differs from BCI, by removing /bin/bash from root:
RUN printf "root:x:0:0:root:/root:/usr/bin/false\nnobody:x:65534:65534:nobody:/var/lib/nobody:/usr/bin/false\n" > /final/etc/passwd

# Go toolchain from the AppCo Go image, as recommended by RFD 0070. The
# version comes from go.mod, so the toolchain is deterministic and bumped by
# Renovate there. The go binary is static, so it runs on any base.
FROM --platform=$BUILDPLATFORM ${GO_CONTAINER_IMAGE} AS go

# The AppCo Go image has no package manager, so the build runs on BCI base,
# which provides the extra tools needed by the build (make) and by xx (file,
# flock, sed, grep), with the Go toolchain copied from AppCo Go.
FROM --platform=$BUILDPLATFORM registry.suse.com/bci/bci-base:16.0 AS builder
RUN zypper --non-interactive install --no-recommends \
        make file sed grep util-linux && \
    zypper clean -a
COPY --from=go /usr/lib64/go/*/ /usr/local/go/
ENV GOPATH=/go \
    GOTOOLCHAIN=local \
    PATH=/usr/local/go/bin:$PATH

WORKDIR /src
COPY go.sum \
     go.mod \
     Makefile \
     /src
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY pkg /src/pkg
COPY hack /src/hack
COPY main.go /src

# Ensures that the binary that was built was cross-compiled correctly
# and is valid on the target platform.
COPY --from=xx / /

ARG TARGETPLATFORM
RUN xx-go --wrap && mkdir -p /run/lock

# By setting the version as an argument, we can avoid running the version logic 
# a second time (inside the Docker build process). Therefore, removing the need
# to access the .git dir.
ARG VERSION
RUN --mount=type=cache,target=/go/pkg/mod \
    VERSION=${VERSION} TARGET_BIN=/out/compliance-operator make build
RUN xx-verify --static /out/compliance-operator

FROM base AS final

COPY --from=user-setup /final/ /
COPY --from=builder /out/compliance-operator /usr/bin/compliance-operator

# Aligns nobody user ID with BCI.
USER 65534:65534

CMD ["/usr/bin/compliance-operator"]
