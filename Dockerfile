# SPDX-License-Identifier: Apache-2.0
#
# All-in-one Spillway DDoS Scrubber image:
#   - FD.io VPP + compiled fastacl_plugin.so (C data plane)
#   - GoBGP v4.12.0 (gobgpd + gobgp CLI for Unicast Diversion & RFC 8955/8956 FlowSpec)
#   - Spillway Control Plane & Web UI (Python stdlib + vpp_papi)

ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION} AS builder

ARG VPP_REPO=2510
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg \
      build-essential cmake ninja-build \
      libnl-3-dev libnl-genl-3-dev python3 python3-ply \
    && curl -fsSL "https://packagecloud.io/install/repositories/fdio/${VPP_REPO}/script.deb.sh" | bash \
    && apt-get install -y --no-install-recommends \
      vpp vpp-dev libvppinfra libvppinfra-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY src ./src

RUN cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -G Ninja \
    && cmake --build /build -j"$(nproc)"

FROM ubuntu:${UBUNTU_VERSION}

ARG VPP_REPO=2510
ARG GOBGP_VERSION=4.12.0
ENV DEBIAN_FRONTEND=noninteractive \
    FASTACL_UI_HOST=0.0.0.0 \
    FASTACL_UI_PORT=8080 \
    FASTACL_UI_BACKEND=vpp \
    FASTACL_UI_DB=/var/lib/fastacl/fastacl.db \
    FASTACL_UI_AUTO_RESTORE=true \
    FASTACL_GOBGP_MODE=live \
    FASTACL_GOBGP_HOST=127.0.0.1 \
    FASTACL_GOBGP_PORT=50051 \
    FASTACL_GOBGP_ASN=65001 \
    FASTACL_GOBGP_ROUTER_ID=192.0.2.1 \
    FASTACL_GOBGP_LISTEN_PORT=179

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg iproute2 \
      libnl-3-200 libnl-genl-3-200 \
      python3 python3-vpp-api \
    && curl -fsSL "https://packagecloud.io/install/repositories/fdio/${VPP_REPO}/script.deb.sh" | bash \
    && apt-get install -y --no-install-recommends \
      vpp vpp-plugin-core libvppinfra \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VERSION}/gobgp_${GOBGP_VERSION}_linux_${ARCH}.tar.gz" \
       | tar -xz -C /usr/local/bin gobgp gobgpd \
    && chmod +x /usr/local/bin/gobgp /usr/local/bin/gobgpd \
    && mkdir -p /etc/gobgp /var/lib/fastacl /run/vpp /opt/fastacl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/lib/vpp_plugins/fastacl_plugin.so /opt/fastacl/lib/vpp_plugins/fastacl_plugin.so
COPY --from=builder /build/fastacl.api.json /usr/share/vpp/api/plugins/fastacl.api.json
COPY webui /opt/fastacl/webui
COPY docker/entrypoint.sh /usr/local/bin/spillway-entrypoint
RUN chmod +x /usr/local/bin/spillway-entrypoint \
    && VPP_PLUGIN_DIR="/usr/lib/$(uname -m)-linux-gnu/vpp_plugins" \
    && mkdir -p "${VPP_PLUGIN_DIR}" \
    && ln -sf /opt/fastacl/lib/vpp_plugins/fastacl_plugin.so "${VPP_PLUGIN_DIR}/fastacl_plugin.so"

ENV FASTACL_API_JSON=/usr/share/vpp/api/plugins/fastacl.api.json \
    PYTHONPATH=/opt/fastacl

WORKDIR /opt/fastacl
EXPOSE 8080 179 50051

VOLUME ["/var/lib/fastacl"]
ENTRYPOINT ["/usr/local/bin/spillway-entrypoint"]
