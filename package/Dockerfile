# check=skip=InvalidDefaultArgInFrom
# Go builder image. Passed in by the Makefile from go.mod, so the toolchain
# version is never hardcoded here.
ARG GO_CONTAINER_IMAGE

# Image that provides the cross compilation verification tooling.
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

# Builds directly on the AppCo Go image, as recommended by RFD 0070. The
# version comes from go.mod, so the toolchain is deterministic and bumped by
# Renovate there. The image only ships bash and go, so the build calls go
# directly. The binary is pure Go (CGO_ENABLED=0), so cross compiling only
# needs GOOS/GOARCH and no extra OS packages are mixed into this image.
FROM --platform=$BUILDPLATFORM ${GO_CONTAINER_IMAGE} AS builder

WORKDIR /src
COPY go.sum \
     go.mod \
     /src/
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY pkg /src/pkg
COPY main.go /src

# By setting the version as an argument, we can avoid running the version logic
# a second time (inside the Docker build process). Therefore, removing the need
# to access the .git dir.
# Mirrors GO_TAGS and LINKFLAGS from hack/make/build.mk.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
ARG COMMIT
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -tags "netgo osusergo" \
        -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${COMMIT} -extldflags -static -w -s" \
        -o /out/compliance-operator

# Ensures that the binary that was built was cross-compiled correctly and is
# valid on the target platform. Runs on BCI base, of the same SLE version as
# the final image, as xx-verify needs file and flock. Only the verified
# binary is copied into the final image.
FROM --platform=$BUILDPLATFORM registry.suse.com/bci/bci-base:16.0 AS verify
RUN zypper --non-interactive install --no-recommends file util-linux && \
    zypper clean -a && \
    mkdir -p /run/lock
COPY --from=xx / /
ARG TARGETPLATFORM
COPY --from=builder /out/compliance-operator /out/compliance-operator
RUN xx-verify --static /out/compliance-operator

FROM base AS final

COPY --from=user-setup /final/ /
COPY --from=verify /out/compliance-operator /usr/bin/compliance-operator

# Aligns nobody user ID with BCI.
USER 65534:65534

CMD ["/usr/bin/compliance-operator"]
