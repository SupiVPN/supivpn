#!/bin/sh
# Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
# SPDX-License-Identifier: AGPL-3.0-only
# Run only in the disposable Debian backports test image.
set -eu
test -f /.dockerenv
test "$(id -u)" -eq 0
set -- /packages/supivpn*.deb
test "$#" -eq 4
export DEBIAN_FRONTEND=noninteractive
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
apt-get --error-on=any update
apt-get -y --no-install-recommends install ca-certificates
cat > /etc/apt/sources.list.d/debian-backports.sources <<'EOF'
Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
apt-get --error-on=any update
apt-cache policy openvpn
apt-get -y --no-remove --no-install-recommends install openvpn/trixie-backports "$@"
dpkg-query -W openvpn supivpn supivpn-node supivpn-controller supivpn-cli
/usr/sbin/openvpn --version
/usr/sbin/supivpn-setup plan --config /usr/share/supivpn/examples/setup.example.json
# Exercise the installed version check and key generator with disposable data.
key_dir=$(mktemp -d)
/usr/sbin/supivpn-profile -init -server-key "$key_dir/server.key"
test -s "$key_dir/server.key"
