# SPDX-License-Identifier: Apache-2.0
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
COPY docker/apt-install.sh docker/install-vpp.sh /tmp/
ARG VPP_REPO=2510
ENV DEBIAN_FRONTEND=noninteractive
RUN bash /tmp/apt-install.sh ca-certificates curl gnupg python3 ethtool \
    && bash /tmp/install-vpp.sh "$VPP_REPO" vpp libvppinfra \
    && command -v vpp_get_stats && rm -rf /var/lib/apt/lists/*
COPY monitoring/collector.py /collector.py
USER 65534
ENTRYPOINT ["python3", "-B", "/collector.py"]
