# SPDX-License-Identifier: Apache-2.0
# Standalone container image for the Spillway Web UI.
#
# Demo mode:
#   docker build -f webui/Dockerfile -t spillway-webui .
#   docker run --rm -p 127.0.0.1:8080:8080 spillway-webui --backend mock --demo
#
# Live VPP mode (mount VPP's /run/vpp socket and fastacl.api.json):
#   docker run -d --restart unless-stopped -p 127.0.0.1:8080:8080 --group-add "$(stat -c %g /run/vpp/api.sock)" \
#     -v /run/vpp:/run/vpp:ro \
#     -v /path/to/fastacl.api.json:/etc/fastacl/fastacl.api.json:ro \
#     -e FASTACL_UI_PASS_HASH \
#     -e FASTACL_API_JSON=/etc/fastacl/fastacl.api.json \
#     spillway-webui --backend vpp

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${UBUNTU_IMAGE}
COPY docker/install-vpp.sh /tmp/install-vpp.sh

ARG VPP_REPO=2510
ENV DEBIAN_FRONTEND=noninteractive \
    FASTACL_UI_HOST=0.0.0.0 \
    FASTACL_UI_PORT=8080 \
    FASTACL_UI_DB=/var/lib/fastacl/fastacl.db \
    FASTACL_UI_AUTO_RESTORE=true \
    PYTHONPATH=/app

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gnupg \
      python3 \
      tini \
    && bash /tmp/install-vpp.sh "$VPP_REPO" python3-vpp-api \
    && useradd --uid 10001 --user-group --no-create-home spillway \
    && install -d -o spillway -g spillway -m 0750 /var/lib/fastacl /run/spillway \
    && rm -rf /var/lib/apt/lists/* /tmp/install-vpp.sh

WORKDIR /app
COPY webui/*.py /app/webui/
COPY webui/static /app/webui/static
COPY LICENSE NOTICE /usr/share/doc/spillway/
COPY docker/launch.py /usr/local/lib/spillway/launch.py
COPY docker/entrypoint.sh /usr/local/bin/spillway-entrypoint
# The UI user cannot write bytecode, so without this every start and probe compiles the sources again.
RUN python3 -m compileall -q /app/webui

USER spillway
EXPOSE 8080
VOLUME ["/var/lib/fastacl"]
HEALTHCHECK --interval=10s --timeout=10s --start-period=120s CMD ["/usr/local/bin/spillway-entrypoint", "health"]
# As PID 1 the launcher would ignore a stop until its signal handlers are installed.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/spillway-entrypoint", "standalone"]
