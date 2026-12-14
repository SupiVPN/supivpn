# Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
# SPDX-License-Identifier: AGPL-3.0-only
# QEMU is a test tool here, not a SupiVPN deployment image.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-arm qemu-system-x86 qemu-utils qemu-efi-aarch64 \
    genisoimage && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
