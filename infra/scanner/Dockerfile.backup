# # # syntax=docker/dockerfile:1.7
# # #
# # # praman-scanner: the Temporal worker for Phase 3 discovery plus every CLI its
# # # activities call. Build from the repository root:
# # #
# # #   docker build -f infra/scanner/Dockerfile -t praman/scanner:0.4.0 .
# # # Tool versions are pinned (PRD locked stack). bump them here only.
# # #   BBOT 3.1.0, semgrep 1.189.0, mitmproxy2swagger 0.15.0  (uv tools, isolated venvs)
# # #   retire.js 6.1.2, cdxgen 12.9.3                          (Node 22)
# # #   wappalyzergo v0.3.14 (wrapped by tools/wappalyzer-cli)  (Go 1.26)
<<<<<<< HEAD
# # #   cloudlist v1.5.1, syft v1.57.2, openapi-diff 2.1.7       (Go / Go / Java 17)
=======
# # #   cloudlist v1.5.1, TruffleHog v3.100.2, gocsaf pinned revision (Go)
# # #   syft v1.57.2, openapi-diff 2.1.7                         (Go / Java 17)
>>>>>>> origin/phase5-threat-vendor-intel
# # #   php-soap/wsdl-reader 0.35.0 (wrapped by tools/wsdl-cli)  (PHP 8.4)

ARG GO_VERSION=1.26
ARG NODE_VERSION=22
ARG PHP_VERSION=8.4
ARG UV_VERSION=0.13.15
ARG SYFT_VERSION=v1.57.2
ARG TRIVY_VERSION=0.76.2
ARG GUARDDOG_VERSION=3.2.0
ARG TRUFFLEHOG_VERSION=v3.100.2
ARG GOCSAF_CSAF_REV=e3d2a863e1a73fbffba65a9370ac8bd460898bfd
ARG TARGETARCH

# # # ---------------------------------------------------------------- Go tools
# # FROM golang:${GO_VERSION}-bookworm AS go-tools
# # ARG WAPPALYZERGO_VERSION=v0.3.14
# # ARG CLOUDLIST_VERSION=v1.5.1
# # WORKDIR /src/wappalyzer-cli
# # COPY tools/wappalyzer-cli/main.go ./
# # RUN go mod init praman.local/wappalyzer-cli \
# #  && go get github.com/projectdiscovery/wappalyzergo@${WAPPALYZERGO_VERSION} \
# #  && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wappalyzer-cli . \
# #  && CGO_ENABLED=0 GOBIN=/out go install -trimpath \
# #       github.com/projectdiscovery/cloudlist/cmd/cloudlist@${CLOUDLIST_VERSION}

# # # ---------------------------------------------------------------- PHP wsdl-reader
# # FROM php:${PHP_VERSION}-cli-bookworm AS php-tools
# # RUN apt-get update && apt-get install -y --no-install-recommends libxslt1-dev libicu-dev \
# #  && docker-php-ext-install xsl bcmath intl \
# #  && rm -rf /var/lib/apt/lists/*
# # COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
# # WORKDIR /opt/wsdl-cli
# # COPY tools/wsdl-cli/composer.json tools/wsdl-cli/wsdl-reader-cli.php ./
# # RUN composer install --no-dev --no-interaction --no-progress --prefer-dist

# # # ---------------------------------------------------------------- openapi-diff (verified jar)
# # FROM debian:bookworm-slim AS jars
# # ARG OPENAPI_DIFF_VERSION=2.1.7
# # RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
# #  && rm -rf /var/lib/apt/lists/*
# # WORKDIR /opt/openapi-diff
# # RUN base="https://repo1.maven.org/maven2/org/openapitools/openapidiff/openapi-diff-cli/${OPENAPI_DIFF_VERSION}" \
# #  && jar="openapi-diff-cli-${OPENAPI_DIFF_VERSION}-all.jar" \
# #  && curl -fsSLo openapi-diff-cli.jar "${base}/${jar}" \
# #  && echo "$(curl -fsSL "${base}/${jar}.sha1")  openapi-diff-cli.jar" | sha1sum -c -

# # FROM anchore/syft:${SYFT_VERSION} AS syft
# # FROM node:${NODE_VERSION}-bookworm-slim AS node
# # FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

# # # ---------------------------------------------------------------- runtime
# # # ---------------------------------------------------------------- PHP wsdl-reader

# ----------------------------------------------------------------
# Go tools
# ----------------------------------------------------------------
FROM golang:${GO_VERSION}-bookworm AS go-tools

ARG WAPPALYZERGO_VERSION=v0.3.14
<<<<<<< HEAD
ARG CLOUDLIST_VERSION=v1.5.1
=======
ARG CLOUDLIST_VERSION=1.5.1
ARG TARGETARCH
# Re-declare the global pins: an ARG set before the first FROM is empty inside a stage.
ARG TRUFFLEHOG_VERSION
ARG GOCSAF_CSAF_REV
>>>>>>> origin/phase5-threat-vendor-intel

WORKDIR /src/wappalyzer-cli

COPY tools/wappalyzer-cli/main.go ./

# Initialize Go module separately.
RUN go mod init praman.local/wappalyzer-cli

# Download WappalyzerGo dependency separately.
RUN go get github.com/projectdiscovery/wappalyzergo@${WAPPALYZERGO_VERSION}

# Build Wappalyzer CLI.
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/wappalyzer-cli .

# Install Cloudlist separately.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl unzip \
    && rm -rf /var/lib/apt/lists/*

<<<<<<< HEAD
RUN curl -fsSLo /tmp/cloudlist.zip \
    https://github.com/projectdiscovery/cloudlist/releases/download/v1.5.1/cloudlist_1.5.1_linux_amd64.zip \
    && echo '5bd58f5c3df8f730ea57219627e4970378dde2ca067185278812a4c75b958578  /tmp/cloudlist.zip' | sha256sum -c - \
=======
RUN case "${TARGETARCH}" in \
      amd64) cloudlist_arch="amd64"; cloudlist_sha="5bd58f5c3df8f730ea57219627e4970378dde2ca067185278812a4c75b958578" ;; \
      arm64) cloudlist_arch="arm64"; cloudlist_sha="52b0b776023dae4079d1ae2633a724f2949f35f39137800a00c5bc9d45430870" ;; \
      *) echo "unsupported scanner architecture: ${TARGETARCH}"; exit 1 ;; \
    esac \
    && curl -fsSLo /tmp/cloudlist.zip \
      "https://github.com/projectdiscovery/cloudlist/releases/download/v${CLOUDLIST_VERSION}/cloudlist_${CLOUDLIST_VERSION}_linux_${cloudlist_arch}.zip" \
    && echo "${cloudlist_sha}  /tmp/cloudlist.zip" | sha256sum -c - \
>>>>>>> origin/phase5-threat-vendor-intel
    && unzip -j /tmp/cloudlist.zip cloudlist -d /out \
    && chmod 0755 /out/cloudlist \
    && rm /tmp/cloudlist.zip

<<<<<<< HEAD
=======
# TruffleHog's go.mod has replace directives, so `go install pkg@version` is refused:
# use the checksum-verified release binary instead.
RUN th_version="${TRUFFLEHOG_VERSION#v}" \
    && case "${TARGETARCH}" in \
      amd64) th_sha="95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6" ;; \
      arm64) th_sha="50c31206b9a4e8db118b673af3085d5b4d326d73e472219232724bf0a2685a63" ;; \
      *) echo "unsupported scanner architecture: ${TARGETARCH}"; exit 1 ;; \
    esac \
    && curl -fsSLo /tmp/trufflehog.tar.gz \
      "https://github.com/trufflesecurity/trufflehog/releases/download/${TRUFFLEHOG_VERSION}/trufflehog_${th_version}_linux_${TARGETARCH}.tar.gz" \
    && echo "${th_sha}  /tmp/trufflehog.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trufflehog.tar.gz -C /out trufflehog \
    && chmod 0755 /out/trufflehog \
    && rm /tmp/trufflehog.tar.gz

# gocsaf/csaf v4 has no tagged release, so `go install pkg@rev` cannot resolve "latest":
# build the pinned commit from a checkout instead.
RUN git clone https://github.com/gocsaf/csaf.git /src/csaf \
    && git -C /src/csaf checkout --detach "${GOCSAF_CSAF_REV}" \
    && cd /src/csaf \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/csaf_downloader ./cmd/csaf_downloader

>>>>>>> origin/phase5-threat-vendor-intel

# ----------------------------------------------------------------
# PHP WSDL reader
# ----------------------------------------------------------------
FROM php:${PHP_VERSION}-cli-bookworm AS php-tools

RUN apt-get update && apt-get install -y --no-install-recommends \
    libxslt1-dev \
    libicu-dev \
    libzip-dev \
    unzip \
    && docker-php-ext-install xsl bcmath intl zip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /opt/wsdl-cli

COPY tools/wsdl-cli/composer.json tools/wsdl-cli/wsdl-reader-cli.php ./

RUN composer install \
    --no-dev \
    --no-interaction \
    --no-progress \
    --prefer-dist


# ----------------------------------------------------------------
# OpenAPI diff
# ----------------------------------------------------------------
FROM debian:bookworm-slim AS jars

ARG OPENAPI_DIFF_VERSION=2.1.7

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/openapi-diff

RUN base="https://repo1.maven.org/maven2/org/openapitools/openapidiff/openapi-diff-cli/${OPENAPI_DIFF_VERSION}" \
    && jar="openapi-diff-cli-${OPENAPI_DIFF_VERSION}-all.jar" \
    && curl -fsSLo openapi-diff-cli.jar "${base}/${jar}" \
    && echo "$(curl -fsSL "${base}/${jar}.sha1")  openapi-diff-cli.jar" | sha1sum -c -


# ----------------------------------------------------------------
# External tool images
# ----------------------------------------------------------------
FROM anchore/syft:${SYFT_VERSION} AS syft

FROM node:${NODE_VERSION}-bookworm-slim AS node

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv


# ----------------------------------------------------------------
# Scanner runtime
# ----------------------------------------------------------------
FROM php:${PHP_VERSION}-cli-bookworm AS scanner

<<<<<<< HEAD
# Runtime libraries only.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
=======
ARG TRIVY_VERSION
ARG GUARDDOG_VERSION
ARG TARGETARCH

# Runtime libraries only.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
>>>>>>> origin/phase5-threat-vendor-intel
    git \
    openjdk-17-jre-headless \
    tini \
    libxslt1.1 \
    libicu72 \
    libzip4 \
    && rm -rf /var/lib/apt/lists/*

<<<<<<< HEAD
=======
RUN case "${TARGETARCH}" in \
      amd64) trivy_arch="Linux-64bit"; trivy_sha="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf" ;; \
      arm64) trivy_arch="Linux-ARM64"; trivy_sha="ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3" ;; \
      *) echo "unsupported scanner architecture: ${TARGETARCH}"; exit 1 ;; \
    esac \
    && curl -fsSLo /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_arch}.tar.gz" \
    && echo "${trivy_sha}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tar.gz

>>>>>>> origin/phase5-threat-vendor-intel
# Reuse PHP extensions compiled in php-tools.
COPY --from=php-tools /usr/local/lib/php/extensions/ /usr/local/lib/php/extensions/
COPY --from=php-tools /usr/local/etc/php/conf.d/ /usr/local/etc/php/conf.d/


# ----------------------------------------------------------------
# Node.js tools: retire.js and cdxgen
# ----------------------------------------------------------------
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules

RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && npm install \
        --global \
        --omit=dev \
        --no-audit \
        --no-fund \
        --progress=false \
        --fetch-retries=2 \
        --fetch-timeout=300000 \
        retire@6.1.2 \
        @cyclonedx/cdxgen@12.9.3 \
    && npm cache clean --force


# ----------------------------------------------------------------
# Go / Java / PHP tools
# ----------------------------------------------------------------
<<<<<<< HEAD
COPY --from=go-tools /out/wappalyzer-cli /out/cloudlist /usr/local/bin/

=======
COPY --from=go-tools \
    /out/wappalyzer-cli \
    /out/cloudlist \
    /out/trufflehog \
    /out/csaf_downloader \
    /usr/local/bin/

COPY sim/intel /opt/praman/sim/intel

>>>>>>> origin/phase5-threat-vendor-intel
COPY --from=syft /syft /usr/local/bin/syft

COPY --from=jars /opt/openapi-diff /opt/openapi-diff

COPY --from=php-tools /opt/wsdl-cli /opt/wsdl-cli

RUN printf '#!/bin/sh\nexec java -jar /opt/openapi-diff/openapi-diff-cli.jar "$@"\n' \
    > /usr/local/bin/openapi-diff \
    && printf '#!/bin/sh\nexec php /opt/wsdl-cli/wsdl-reader-cli.php "$@"\n' \
    > /usr/local/bin/wsdl-reader-cli \
    && chmod 0755 \
        /usr/local/bin/openapi-diff \
        /usr/local/bin/wsdl-reader-cli


# ----------------------------------------------------------------
# Python 3.12 and isolated scanner CLIs
# ----------------------------------------------------------------
COPY --from=uv /uv /uvx /usr/local/bin/

ENV UV_PYTHON_INSTALL_DIR=/opt/python \
    UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN uv python install 3.12

RUN uv tool install --python 3.12 bbot==3.1.0

RUN uv tool install --python 3.12 semgrep==1.189.0

RUN uv tool install --python 3.12 mitmproxy2swagger==0.15.0

<<<<<<< HEAD
=======
RUN uv tool install --python 3.12 guarddog==${GUARDDOG_VERSION}

>>>>>>> origin/phase5-threat-vendor-intel

# ----------------------------------------------------------------
# PRAMAN backend worker
# ----------------------------------------------------------------
ENV UV_PROJECT_ENVIRONMENT=/opt/praman/venv
<<<<<<< HEAD

WORKDIR /opt/praman/backend

COPY backend/pyproject.toml backend/uv.lock ./

RUN uv sync --frozen --no-dev --no-install-project --python 3.12

COPY backend/ ./

RUN uv sync --frozen --no-dev --python 3.12

=======

WORKDIR /opt/praman/backend

COPY backend/pyproject.toml backend/uv.lock ./

RUN uv sync --frozen --no-dev --extra ml --no-install-project --python 3.12

COPY backend/ ./

RUN uv sync --frozen --no-dev --extra ml --python 3.12

>>>>>>> origin/phase5-threat-vendor-intel

# ----------------------------------------------------------------
# Runtime user and permissions
# ----------------------------------------------------------------
RUN useradd --system \
    --uid 10001 \
    --create-home \
    --home-dir /home/praman \
    praman \
    && mkdir -p /var/lib/praman/runs \
<<<<<<< HEAD
    && chown -R praman:praman /var/lib/praman
=======
    && chown -R praman:praman /var/lib/praman \
    && chown -R praman /opt/uv-tools/guarddog/lib/python3.12/site-packages/guarddog/analyzer/metadata/resources
# ^ GuardDog refreshes its popular-package lists in its install folder (a public list;
#   no bank data is sent), so the non-root worker user must own that folder.
>>>>>>> origin/phase5-threat-vendor-intel

USER praman

ENV PATH=/opt/praman/venv/bin:$PATH \
    SIM_ROOT=/opt/praman \
    TARGET_POLICY_PATH=/opt/praman/infra/target_policy.yml \
    DISCOVERY_ARTIFACT_DIR=/var/lib/praman/runs \
    PASSIVE_ONLY=true


# ----------------------------------------------------------------
# Verify required scanner tools
# ----------------------------------------------------------------
RUN for tool in \
    bbot \
    semgrep \
    mitmproxy2swagger \
    retire \
    cdxgen \
    wappalyzer-cli \
    cloudlist \
<<<<<<< HEAD
    syft \
=======
    trufflehog \
    csaf_downloader \
    syft \
    trivy \
    guarddog \
>>>>>>> origin/phase5-threat-vendor-intel
    openapi-diff \
    wsdl-reader-cli; do \
    command -v "$tool" >/dev/null || { echo "missing $tool"; exit 1; }; \
    done


# ----------------------------------------------------------------
# Container startup
# ----------------------------------------------------------------
ENTRYPOINT ["/usr/bin/tini", "--"]

CMD ["python", "-m", "workers.worker"]
