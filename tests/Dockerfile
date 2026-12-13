# SPDX-License-Identifier: Apache-2.0
#
# Self-contained build and integration-test image for Spillway against FD.io VPP.
#
# Usage:
#   docker build -f tests/Dockerfile --build-arg VPP_REPO=2510 -t fastacl-vpp-test:2510 .
#   docker run --rm -v "$PWD:/src:ro" fastacl-vpp-test:2510

ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION}

ARG VPP_REPO=2510
ARG GOBGP_VERSION=4.12.0
ENV DEBIAN_FRONTEND=noninteractive \
    VPP_REPO=${VPP_REPO} \
    GOBGP_VERSION=${GOBGP_VERSION}

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gnupg \
      build-essential \
      cmake \
      ninja-build \
      libnl-3-dev \
      libnl-genl-3-dev \
      python3 \
      python3-pip \
      python3-ply \
      python3-pytest \
      python3-scapy \
      iproute2 \
    && curl -fsSL "https://packagecloud.io/install/repositories/fdio/${VPP_REPO}/script.deb.sh" | bash \
    && apt-get install -y --no-install-recommends \
      vpp \
      vpp-dev \
      vpp-plugin-core \
      libvppinfra \
      libvppinfra-dev \
      python3-vpp-api \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VERSION}/gobgp_${GOBGP_VERSION}_linux_${ARCH}.tar.gz" \
       | tar -xz -C /usr/local/bin gobgp gobgpd \
    && chmod +x /usr/local/bin/gobgp /usr/local/bin/gobgpd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY tests/entrypoint.sh /usr/local/bin/fastacl-test-entrypoint
RUN chmod +x /usr/local/bin/fastacl-test-entrypoint

ENTRYPOINT ["/usr/local/bin/fastacl-test-entrypoint"]
