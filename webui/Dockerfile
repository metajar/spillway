# SPDX-License-Identifier: Apache-2.0
# Standalone container image for the Spillway Web UI.
#
# Demo mode:
#   docker build -f webui/Dockerfile -t spillway-webui .
#   docker run --rm -p 8080:8080 -e FASTACL_UI_PASS=secret spillway-webui --backend mock --demo
#
# Live VPP mode (mount VPP's /run/vpp socket and fastacl.api.json):
#   docker run --rm -p 8080:8080 \
#     -v /run/vpp:/run/vpp \
#     -v /path/to/fastacl.api.json:/etc/fastacl/fastacl.api.json:ro \
#     -e FASTACL_UI_PASS=secret \
#     -e FASTACL_API_JSON=/etc/fastacl/fastacl.api.json \
#     spillway-webui --backend vpp

ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION}

ARG VPP_REPO=2510
ENV DEBIAN_FRONTEND=noninteractive \
    FASTACL_UI_HOST=0.0.0.0 \
    FASTACL_UI_PORT=8080

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gnupg \
      python3 \
    && curl -fsSL "https://packagecloud.io/install/repositories/fdio/${VPP_REPO}/script.deb.sh" | bash \
    && apt-get install -y --no-install-recommends \
      python3-vpp-api \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY webui /app/webui

EXPOSE 8080
ENTRYPOINT ["python3", "-m", "webui"]
