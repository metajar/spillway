# SPDX-License-Identifier: Apache-2.0
#
# All-in-one Spillway DDoS Scrubber image:
#   - FD.io VPP + compiled fastacl_plugin.so (C data plane)
#   - GoBGP v4.12.0 (gobgpd + gobgp CLI for Unicast Diversion & RFC 8955/8956 FlowSpec)
#   - Spillway Control Plane & Web UI (Python stdlib + vpp_papi)

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${UBUNTU_IMAGE} AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY docker/apt-install.sh docker/install-vpp.sh /tmp/

ARG VPP_REPO=2510
ENV DEBIAN_FRONTEND=noninteractive

RUN bash /tmp/apt-install.sh \
      ca-certificates curl gnupg \
      build-essential cmake ninja-build \
      libnl-3-dev libnl-genl-3-dev python3 python3-ply \
    && bash /tmp/install-vpp.sh "$VPP_REPO" vpp vpp-dev libvppinfra libvppinfra-dev \
    && rm -rf /var/lib/apt/lists/* /tmp/apt-install.sh /tmp/install-vpp.sh

WORKDIR /src
COPY CMakeLists.txt ./
COPY src ./src

RUN cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -G Ninja \
    && cmake --build /build -j"$(nproc)"

FROM ${UBUNTU_IMAGE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY docker/apt-install.sh docker/install-vpp.sh /tmp/

ARG VPP_REPO=2510
ARG GOBGP_VERSION=4.12.0
# From gobgp_${GOBGP_VERSION}_checksums.txt of the release.
ARG GOBGP_SHA256_AMD64=d8c13378acab82f2c962b1dc865b431f0c3f111cd027099f3b8da3f0a5ec6e8c
ARG GOBGP_SHA256_ARM64=f9709506edff175f91afada711b680fafb24cb44717b5fd384ff905c5eddaa81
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

RUN bash /tmp/apt-install.sh \
      ca-certificates curl gnupg iproute2 libcap2-bin tini \
      libnl-3-200 libnl-genl-3-200 \
      python3 \
    && bash /tmp/install-vpp.sh "$VPP_REPO" vpp vpp-plugin-core libvppinfra python3-vpp-api \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL --retry 5 --retry-all-errors -o /tmp/gobgp.tar.gz "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VERSION}/gobgp_${GOBGP_VERSION}_linux_${ARCH}.tar.gz" \
    && SHA256="GOBGP_SHA256_${ARCH^^}" \
    && echo "${!SHA256}  /tmp/gobgp.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gobgp.tar.gz -C /usr/local/bin gobgp gobgpd \
    && chmod +x /usr/local/bin/gobgp /usr/local/bin/gobgpd \
    && setcap cap_net_bind_service=+ep /usr/local/bin/gobgpd \
    && useradd --uid 10001 --user-group --groups vpp --no-create-home spillway \
    && install -d -o spillway -g spillway -m 0750 /var/lib/fastacl \
    && mkdir -p /etc/gobgp /run/vpp /run/spillway /var/log/vpp /opt/fastacl \
    && rm -rf /var/lib/apt/lists/* /tmp/apt-install.sh /tmp/install-vpp.sh /tmp/gobgp.tar.gz

# VPP keeps a copy of every binary API message in the main heap while api-trace is on, and
# rule batches eventually exhaust it. Drop the packaged stanza and fail if any is left.
RUN sed -i '/^api-trace[[:space:]]*{/,/^}/d' /etc/vpp/startup.conf \
    && ! grep -Eq '^[[:space:]]*api-trace' /etc/vpp/startup.conf

COPY --from=builder /build/lib/vpp_plugins/fastacl_plugin.so /opt/fastacl/lib/vpp_plugins/fastacl_plugin.so
ENV FASTACL_API_JSON=/usr/share/vpp/api/plugins/fastacl.api.json \
    PYTHONPATH=/opt/fastacl
COPY --from=builder /build/src/plugins/fastacl/fastacl.api.json ${FASTACL_API_JSON}
RUN python3 -c 'import json, os, vpp_papi; assert json.load(open(os.environ["FASTACL_API_JSON"]))["messages"]' \
    && grep -Eq '^[[:space:]]*nodaemon([[:space:]]|$)' /etc/vpp/startup.conf
COPY webui/*.py /opt/fastacl/webui/
COPY webui/static /opt/fastacl/webui/static
COPY LICENSE NOTICE /usr/share/doc/spillway/
COPY docker/launch.py /usr/local/lib/spillway/launch.py
COPY docker/entrypoint.sh /usr/local/bin/spillway-entrypoint
# The UI user cannot write bytecode, so without this every start and probe compiles the sources again.
RUN python3 -m compileall -q /opt/fastacl/webui
RUN VPP_PLUGIN_DIR="/usr/lib/$(uname -m)-linux-gnu/vpp_plugins" \
    && mkdir -p "${VPP_PLUGIN_DIR}" \
    && ln -sf /opt/fastacl/lib/vpp_plugins/fastacl_plugin.so "${VPP_PLUGIN_DIR}/fastacl_plugin.so"

WORKDIR /opt/fastacl
EXPOSE 8080 179 50051

VOLUME ["/var/lib/fastacl"]
HEALTHCHECK --interval=10s --timeout=10s --start-period=120s CMD ["/usr/local/bin/spillway-entrypoint", "health"]
# As PID 1 the launcher would ignore a stop until its signal handlers are installed.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/spillway-entrypoint", "all-in-one"]
