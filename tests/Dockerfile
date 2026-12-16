# SPDX-License-Identifier: Apache-2.0
#
# Self-contained build and integration-test image for Spillway against FD.io VPP.
#
# Usage:
#   docker build -f tests/Dockerfile --build-arg VPP_REPO=2510 -t fastacl-vpp-test:2510 .
#   docker run --rm -v "$PWD:/src:ro" fastacl-vpp-test:2510

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${UBUNTU_IMAGE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY docker/apt-install.sh docker/install-vpp.sh /tmp/

ARG VPP_REPO=2510
ARG GOBGP_VERSION=4.12.0
# From gobgp_${GOBGP_VERSION}_checksums.txt of the release.
ARG GOBGP_SHA256_AMD64=d8c13378acab82f2c962b1dc865b431f0c3f111cd027099f3b8da3f0a5ec6e8c
ARG GOBGP_SHA256_ARM64=f9709506edff175f91afada711b680fafb24cb44717b5fd384ff905c5eddaa81
ENV DEBIAN_FRONTEND=noninteractive \
    VPP_REPO=${VPP_REPO} \
    GOBGP_VERSION=${GOBGP_VERSION}

RUN bash /tmp/apt-install.sh \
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
    && bash /tmp/install-vpp.sh "$VPP_REPO" \
      vpp vpp-dev vpp-plugin-core libvppinfra libvppinfra-dev python3-vpp-api \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL --retry 5 --retry-all-errors -o /tmp/gobgp.tar.gz "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VERSION}/gobgp_${GOBGP_VERSION}_linux_${ARCH}.tar.gz" \
    && SHA256="GOBGP_SHA256_${ARCH^^}" \
    && echo "${!SHA256}  /tmp/gobgp.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gobgp.tar.gz -C /usr/local/bin gobgp gobgpd \
    && chmod +x /usr/local/bin/gobgp /usr/local/bin/gobgpd \
    && rm -rf /var/lib/apt/lists/* /tmp/apt-install.sh /tmp/install-vpp.sh /tmp/gobgp.tar.gz

WORKDIR /work
COPY tests/entrypoint.sh /usr/local/bin/fastacl-test-entrypoint
RUN chmod +x /usr/local/bin/fastacl-test-entrypoint

ENTRYPOINT ["/usr/local/bin/fastacl-test-entrypoint"]
