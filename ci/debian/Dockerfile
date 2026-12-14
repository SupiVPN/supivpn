# Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
# SPDX-License-Identifier: AGPL-3.0-only
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS go
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=go /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"
RUN apt-get update && apt-get install -y --no-install-recommends \
    debhelper build-essential python3 ca-certificates systemd systemd-sysv \
    adduser file lintian libssl-dev liblzo2-dev liblz4-dev libcap-ng-dev \
    pkg-config curl iproute2 && rm -rf /var/lib/apt/lists/*
# Real OpenVPN dependency used only in disposable package/lifecycle tests.
RUN curl --fail --show-error --proto '=https' --tlsv1.2 \
    https://build.openvpn.net/downloads/releases/openvpn-2.7.9.tar.gz -o /tmp/openvpn.tar.gz && \
    printf '%s  %s\n' c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1 /tmp/openvpn.tar.gz | sha256sum -c - && \
    tar -xzf /tmp/openvpn.tar.gz -C /tmp && cd /tmp/openvpn-2.7.9 && \
    ./configure --prefix=/usr --sbindir=/usr/sbin --disable-dco --disable-plugin-auth-pam && \
    make -j2 && make DESTDIR=/tmp/openvpn-package install && \
    mkdir /tmp/openvpn-package/DEBIAN && \
    printf 'Package: openvpn\nVersion: 2.7.9-0supivpntest1\nArchitecture: %s\nMaintainer: SupiVPN <enot@supivpn.com>\nDescription: Disposable OpenVPN test dependency\n' "$(dpkg --print-architecture)" > /tmp/openvpn-package/DEBIAN/control && \
    dpkg-deb --build --root-owner-group /tmp/openvpn-package /opt/openvpn-test.deb && \
    rm -rf /tmp/openvpn*
ENTRYPOINT []
CMD ["/bin/sh"]
