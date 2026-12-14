# Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
# SPDX-License-Identifier: AGPL-3.0-only
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-yaml reprepro gnupg ca-certificates && rm -rf /var/lib/apt/lists/*
CMD ["python3", "-B", "-m", "unittest", "discover", "-s", "tools", "-p", "test_apt_repository.py", "-v"]
