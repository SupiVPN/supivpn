# Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
# Licensed under AGPL-3.0-only. See LICENSE and COPYRIGHT.md.
# SPDX-License-Identifier: AGPL-3.0-only
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG POSTGRES_IMAGE=postgres:18.7-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35
FROM ${GO_IMAGE} AS go
FROM ${POSTGRES_IMAGE}
COPY --from=go /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"
ARG OPENVPN_SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
ARG OPENVPN_VERSION=2.7.10
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-yaml xmlsec1 ca-certificates curl gnupg git \
    build-essential pkg-config libssl-dev liblzo2-dev liblz4-dev libcap-ng-dev \
    iproute2 iptables && rm -rf /var/lib/apt/lists/*
RUN test "${OPENVPN_VERSION}" = "2.7.10" && \
    test "${#OPENVPN_SHA256}" = 64 && \
    curl --fail --show-error --proto '=https' --tlsv1.2 \
      "https://build.openvpn.net/downloads/releases/openvpn-${OPENVPN_VERSION}.tar.gz" -o /tmp/openvpn.tar.gz && \
    printf '%s  %s\n' "${OPENVPN_SHA256}" /tmp/openvpn.tar.gz | sha256sum -c - && \
    tar -xzf /tmp/openvpn.tar.gz -C /tmp && \
    cd "/tmp/openvpn-${OPENVPN_VERSION}" && \
    ./configure --prefix=/usr --sbindir=/usr/sbin --disable-dco --disable-plugin-auth-pam && \
    make -j2 && make install && \
    rm -rf /tmp/openvpn*
RUN useradd --create-home --uid 10001 builder
USER builder
ENTRYPOINT []
CMD ["/bin/sh"]
