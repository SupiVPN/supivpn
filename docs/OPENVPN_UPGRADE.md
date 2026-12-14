# OpenVPN 2.7.10 upgrade review

Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
See [LICENSE](../LICENSE) for copyright ownership and licensing terms.

Reviewed on 14 December 2026 for **SupiVPN v0.10.2**.
Use OpenVPN Community **2.7.10** for new installations.
OpenVPN runs as a separate, unmodified upstream daemon. Updating the SupiVPN
binaries or Lambda ZIPs alone cannot update the daemon.

| SupiVPN | Supported OpenVPN Community versions |
| --- | --- |
| v0.10.0 | 2.7.8 |
| [v0.10.1](https://github.com/SupiVPN/supivpn/releases/tag/v0.10.1) | 2.7.8, 2.7.9 |
| [v0.10.2](https://github.com/SupiVPN/supivpn/releases/tag/v0.10.2) | 2.7.8, 2.7.9, 2.7.10 |

Compatibility with the two older versions lets operators upgrade SupiVPN first.
For the upstream security fixes, upgrade OpenVPN itself to 2.7.10. See the
[previous review](https://github.com/SupiVPN/supivpn/blob/v0.10.1/docs/OPENVPN_UPGRADE.md)
for 2.7.9 and earlier test evidence.

## Release notes and issues

The [2.7.10 release notes](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.10)
cover UDP packet handling (CVE-2026-142094), mbedTLS certificate handling
(CVE-2026-135412) and the non-Windows DNS helper (CVE-2026-142125).
Our native tests use TUN and OpenSSL. Review custom builds, DNS scripts and
clients separately. Incoming certificates with serial numbers longer than
40 bytes are rejected. Check private PKI compatibility before rolling out.

| Change | Operator impact |
| --- | --- |
| [TCP descriptor limits, #1148](https://github.com/OpenVPN/openvpn/issues/1148) | OpenVPN tries to raise the open-file limit for `max-clients` and logs when it cannot. Check the effective systemd limit and keep headroom for management, logs and listeners. TCP remains off by default. |
| [DCO reconnect status, #1146](https://github.com/OpenVPN/openvpn/issues/1146) | Upstream fixed the management status path. SupiVPN examples and tests keep DCO disabled. |
| [Windows service routes, #1151](https://github.com/OpenVPN/openvpn/issues/1151) | Upstream fixed a Community service regression. The shipped profiles omit `route-method`. OpenVPN Connect is a separate client. |
| PKCS#11 management replies | The new multiline format requires management level 7. SupiVPN negotiates level 5 and keeps the existing handshake. |

## Source verification

The archive and detached signature come from the
[official release directory](https://build.openvpn.net/downloads/releases/).
The signing primary matches the
[published fingerprint](https://community.openvpn.net/Downloads/Verify%20signature).

```text
Primary: F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7
Signer:  33DA8C9EAE0EAE8C73172C10822F6DF096D04874
Archive: openvpn-2.7.10.tar.gz
SHA256:  0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
```

Both [native tests](../ci/Dockerfile) and the
[Debian test builder](../ci/debian/Dockerfile) pin this checksum.
The builder's local OpenVPN package is a disposable fixture. Never install
it on an operator host or publish it to the SupiVPN repository.

## Package availability and upgrade

On the review date, [Debian 13 backports](https://packages.debian.org/trixie-backports/openvpn)
listed `2.7.10-1~bpo13+1` for amd64 and arm64. This is outside the published
v0.10.1 dependency range. If no compatible pair is available, wait for a
compatible release or use a reviewed [local build](DEPLOYMENT_MANUAL.md#build-locally).
Never force package dependencies. The node package bounds Debian revisions.
Setup and key generation separately check the exact upstream version in the
executable banner, including rejection of prereleases and unknown versions.

1. Retain the current packages, keys and configuration. Drain one node.
2. Follow the [APT simulation](../DEPLOYMENT.md#install-dependencies-and-packages).
   Upgrade SupiVPN before OpenVPN or install a compatible pair together.
   For an existing host, keep its database layout and skip first-time setup.
3. Check `/usr/sbin/openvpn --version`, restart the pair in the maintenance
   window, and verify management readiness and a fresh bound login before
   proceeding to the next node. Existing tunnels do not survive a daemon restart.
4. If rollback is necessary, restore the previous compatible package pair with
   its keys and configuration. v0.10.1 cannot be paired with 2.7.10. Account
   for the loss of upstream security fixes when reverting the daemon.

Schema 12, SAML ownership checks, active/blocked state, tls-crypt-v2 wrapping
keys, profile credentials and UDP/TCP configuration remain unchanged. Existing
bound profiles need no reissue.

See [build checks](../BUILD.md#debian-packages) for the offline lifecycle tests
and the additional weekly install using the current Debian package. The latter
exercises APT resolution and key bootstrap on a clean container. Real systemd,
native Connect, Windows and DCO acceptance require separate testing.
