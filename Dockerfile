FROM --platform=$BUILDPLATFORM docker.io/library/node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web-build
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
# node:26 ships no corepack. Install the pnpm version package.json pins in
# "packageManager", so the pin has one home.
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt npm install --global "pnpm@$(node -p "require('./package.json').packageManager.split('@')[1]")"
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt \
    --mount=type=cache,target=/root/.local/share/pnpm/store \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt pnpm install --frozen-lockfile
COPY web/ ./
COPY api/cohort-limits.v1.json /src/api/cohort-limits.v1.json
COPY api/admin-api-limits.v1.json /src/api/admin-api-limits.v1.json
COPY api/operation-limits.v1.json /src/api/operation-limits.v1.json
COPY api/endpoint-log-stream-limits.v1.json /src/api/endpoint-log-stream-limits.v1.json
COPY api/posture-limits.v1.json /src/api/posture-limits.v1.json
COPY api/fleet-config-limits.v1.json /src/api/fleet-config-limits.v1.json
COPY api/mdm-settings-limits.v1.json /src/api/mdm-settings-limits.v1.json
COPY api/device-facts-v5-limits.v1.json /src/api/device-facts-v5-limits.v1.json
COPY internal/mdm/ade/ade-onboarding-limits.v1.json /src/internal/mdm/ade/ade-onboarding-limits.v1.json
COPY internal/mdm/enrolmentlife/link-limits.v1.json /src/internal/mdm/enrolmentlife/link-limits.v1.json
COPY internal/mdm/enrolmentlife/profile-limits.v1.json /src/internal/mdm/enrolmentlife/profile-limits.v1.json
COPY internal/mdm/appsbooks/apps-books-limits.v1.json /src/internal/mdm/appsbooks/apps-books-limits.v1.json
COPY internal/runtimesettings/device-view-limits.v1.json /src/internal/runtimesettings/device-view-limits.v1.json
COPY internal/mdm/custompref/custompref-limits.v1.json /src/internal/mdm/custompref/custompref-limits.v1.json
COPY api/remediation-limits.v1.json /src/api/remediation-limits.v1.json
COPY api/catalogue-presentation-limits.v1.json /src/api/catalogue-presentation-limits.v1.json
COPY api/managed-script-limits.v1.json /src/api/managed-script-limits.v1.json
COPY api/migration-wave-limits.v1.json /src/api/migration-wave-limits.v1.json
COPY internal/mdm/applebusiness/businesslimits/apple-business-limits.v1.json /src/internal/mdm/applebusiness/businesslimits/apple-business-limits.v1.json
COPY internal/mdm/pkgcatalogue/observation/package-catalogue-limits.v1.json /src/internal/mdm/pkgcatalogue/observation/package-catalogue-limits.v1.json
COPY internal/mdm/thirdpartypatcher/thirdpartypatcher-limits.v1.json /src/internal/mdm/thirdpartypatcher/thirdpartypatcher-limits.v1.json
COPY internal/customattribute/script-limits.v1.json /src/internal/customattribute/script-limits.v1.json
COPY tools/profilemanifests/manifests/ /src/tools/profilemanifests/manifests/
RUN pnpm run build:image

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-build
ARG TARGETOS=linux
ARG TARGETARCH
ARG BREWMDM_BUILD_COMMIT_SHA=unknown
# The stage evidence image alone sets this to true, which adds the labcapture
# tag: the ordinary image refuses the capture environment keys (#1694).
ARG BREWMDM_LAB_CAPTURE=false
WORKDIR /src
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/cert.pem apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt \
    --mount=type=bind,from=protocol,source=/go,target=/private-protocol/go,ro \
    --mount=type=cache,target=/go/pkg/mod \
    go mod edit -replace=github.com/m7kni/brewmdm-protocol/go=/private-protocol/go && \
    go mod download
COPY . .
# Only the bundle this image just built: a developer's local build never reaches the image.
RUN rm -rf internal/webui/dist
COPY --from=web-build /src/internal/webui/dist ./internal/webui/dist
RUN --mount=type=bind,from=protocol,source=/go,target=/private-protocol/go,ro \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod edit -replace=github.com/m7kni/brewmdm-protocol/go=/private-protocol/go && \
    tags=http2legacy,console_bundle && \
    if [ "${BREWMDM_LAB_CAPTURE}" = "true" ]; then tags="${tags},labcapture"; fi && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -tags="${tags}" -trimpath -ldflags="-s -w -X github.com/m7kni/brewmdm-control-plane/internal/mdm/capture.BuildSourceSHA=${BREWMDM_BUILD_COMMIT_SHA}" -o /out/brewmdmd ./cmd/brewmdmd
RUN --mount=type=bind,from=protocol,source=/go,target=/private-protocol/go,ro \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod edit -replace=github.com/m7kni/brewmdm-protocol/go=/private-protocol/go && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -tags=http2legacy -trimpath -ldflags='-s -w' -o /out/brewmdm-mdm-assets ./cmd/brewmdm-mdm-assets
RUN --mount=type=bind,from=protocol,source=/go,target=/private-protocol/go,ro \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod edit -replace=github.com/m7kni/brewmdm-protocol/go=/private-protocol/go && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -tags=http2legacy -trimpath -ldflags='-s -w' -o /out/brewmdm-mdm-deny ./cmd/brewmdm-mdm-deny
RUN --mount=type=bind,from=protocol,source=/go,target=/private-protocol/go,ro \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod edit -replace=github.com/m7kni/brewmdm-protocol/go=/private-protocol/go && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -tags=http2legacy -trimpath -ldflags='-s -w' -o /out/brewmdm-fleet ./cmd/brewmdm-fleet
RUN install -d -m 0700 /out/endpoint-update-packages /out/package-catalogue

FROM --platform=$BUILDPLATFORM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS sbom-validator-build
ARG TARGETARCH
RUN apt-get update && \
    apt-get install --yes --no-install-recommends ca-certificates curl unzip && \
    rm -rf /var/lib/apt/lists/*
COPY internal/sbom/validation/provision-linux-tools.sh /usr/local/bin/provision-linux-tools
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt \
    /usr/local/bin/provision-linux-tools /out/sbom-validators "${TARGETARCH}"

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG BREWMDM_BUILD_COMMIT_SHA=unknown
LABEL org.opencontainers.image.source="https://github.com/m7kni/brewmdm-control-plane" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.revision="${BREWMDM_BUILD_COMMIT_SHA}"
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-build /out/brewmdmd /usr/local/bin/brewmdmd
COPY --from=go-build /out/brewmdm-mdm-assets /usr/local/bin/brewmdm-mdm-assets
COPY --from=go-build /out/brewmdm-mdm-deny /usr/local/bin/brewmdm-mdm-deny
COPY --from=go-build /out/brewmdm-fleet /usr/local/bin/brewmdm-fleet
COPY --from=go-build --chown=65532:65532 --chmod=0700 /out/endpoint-update-packages /var/lib/brewmdm/endpoint-update-packages
COPY --from=go-build --chown=65532:65532 --chmod=0700 /out/package-catalogue /var/lib/brewmdm/package-catalogue
COPY --from=sbom-validator-build --chown=65532:65532 /out/sbom-validators /opt/brewmdm/sbom-validators
# The licence of this software and the notices of everything linked or bundled into it.
COPY LICENSE /usr/share/doc/brewmdm/LICENSE
COPY web/third-party/ /usr/share/doc/brewmdm/third-party/
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/brewmdmd"]
