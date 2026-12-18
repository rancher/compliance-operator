# check=skip=InvalidDefaultArgInFrom
# Go builder image. Passed in by the Makefile from go.mod, so the toolchain
# version is never hardcoded here.
ARG GO_CONTAINER_IMAGE

# Image that provides cross compilation tooling.
FROM --platform=$BUILDPLATFORM rancher/mirrored-tonistiigi-xx:1.6.1 AS xx

# Minimal BCI base image, as recommended by RFD 0070.
FROM registry.suse.com/bci/bci-nano:16.0 AS base

# BCI base, for the build host stages that need a package manager.
FROM --platform=$BUILDPLATFORM registry.suse.com/bci/bci-base:16.1 AS bci-base

# Besides the binary, the final image only adds a nobody user/group entry,
# so that the UID it runs as (65534) resolves to a named user, as in other
# BCI images. bci-nano does not define it and has no shell to add it, so
# the files are prepared here.
FROM bci-base AS user-setup
COPY --from=base /etc/group /final/etc/group
RUN echo "nobody:x:65534:" >> /final/etc/group && \
    install -dv -m 0755 /final/var/lib/nobody

# Differs from BCI, by removing /bin/bash from root:
RUN printf "root:x:0:0:root:/root:/usr/bin/false\nnobody:x:65534:65534:nobody:/var/lib/nobody:/usr/bin/false\n" > /final/etc/passwd

# Builds directly on the AppCo Go image, as recommended by RFD 0070. The
# version comes from go.mod, so the toolchain is deterministic and bumped by
# Renovate there. Nothing is installed on top of it: the binary is pure Go
# (CGO_ENABLED=0), and xx-go only needs the coreutils the image already has.
FROM --platform=$BUILDPLATFORM ${GO_CONTAINER_IMAGE} AS builder

WORKDIR /src
COPY go.sum \
     go.mod \
     /src/
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY pkg /src/pkg
COPY main.go /src

COPY --from=xx / /
ARG TARGETPLATFORM
RUN xx-go --wrap

# GO_TAGS and LINKFLAGS are passed in by the Makefile (hack/make/build.mk), so
# the version logic is not run a second time inside the Docker build, which
# removes the need to access the .git dir.
ARG GO_TAGS
ARG LINKFLAGS
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 go build -trimpath -tags "${GO_TAGS}" -ldflags "${LINKFLAGS}" \
        -o /out/compliance-operator

# Ensures that the binary that was built was cross-compiled correctly and is
# valid on the target platform. xx-verify needs file and flock, which the
# AppCo Go image does not have, so it runs on BCI base. Only the verified
# binary is copied into the final image.
FROM bci-base AS verify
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
