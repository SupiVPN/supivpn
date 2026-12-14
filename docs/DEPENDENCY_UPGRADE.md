# Dependency refresh

Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
See [LICENSE](../LICENSE) for copyright ownership and licensing terms.

Reviewed on 14 December 2026 for [SupiVPN v0.10.2](https://github.com/SupiVPN/supivpn/releases/tag/v0.10.2).
The baseline is [v0.10.1](https://github.com/SupiVPN/supivpn/releases/tag/v0.10.1).
The [previous review](https://github.com/SupiVPN/supivpn/blob/v0.10.1/docs/DEPENDENCY_UPGRADE.md)
records the earlier upgrade and its test results.

## Updated components

| Component | v0.10.1 | This refresh |
| --- | --- | --- |
| Go build toolchain | 1.27.4 | 1.27.5 |
| AWS SDK core | 1.48.0 | 1.50.0 |
| AWS config / credentials / IMDS | 1.33.21 / 1.21.3 / 1.20.9 | 1.34.0 / 1.22.0 / 1.20.14 |
| EC2 / Secrets Manager | 1.350.0 / 1.51.0 | 1.355.0 / 1.53.0 |
| Smithy | 1.28.9 | 1.30.1 |
| Go sys / text | 0.50.0 / 0.44.0 | 0.51.0 / 0.45.0 |
| govulncheck | 1.10.0 | 1.11.0 |
| Playwright | 1.65.1 | 1.66.0 |
| setup-node | 7.1.0 | 7.2.0 |
| CodeQL Action | 4.39.4 | 4.39.7 |
| Debian 13 generic test VM | 20261021-2638 | 20261209-2687 |

Seven direct and eleven indirect modules changed. All 15 AWS SDK v2 modules
come from the [same upstream revision](https://github.com/aws/aws-sdk-go-v2/commit/720b36e88ae4288f66c00a42753f97142177d99e).
The 25 module paths in [go.mod](../go.mod) are unchanged. See
[third-party notices](../THIRD_PARTY_NOTICES.md) for attribution.

## Compatibility and upstream review

- [Go 1.27.5](https://go.dev/doc/devel/release#go1.27.5) fixes issues in the
  standard library, including HTTP and JSON handling. Rebuild and deploy every
  Go executable and all three Lambda ZIPs. Installing Go on a host does not
  change the runtime compiled into existing binaries.
- [AWS SDK](https://github.com/aws/aws-sdk-go-v2/blob/v1.50.0/CHANGELOG.md)
  changes credential refresh for participating providers. The local Secrets
  Manager test checks that an expired signing identity is replaced within two
  attempts. Separate cases cover access denial, deadline expiry and retry limits.
- [EC2](https://github.com/aws/aws-sdk-go-v2/blob/v1.50.0/service/ec2/CHANGELOG.md)
  changed its request and response encoding. A loopback test exercises the
  SDK with an EC2 Query response and checks that a hibernation-enabled instance
  cannot be treated as safely stopped.
- [CodeQL Action 4.39.7](https://github.com/github/codeql-action/security/advisories/GHSA-r4rr-x8p7-qv2x)
  fixes credential handling for optional registry and external repository inputs.
  Our workflow supplies neither input. Actions remain pinned by commit with
  unchanged permissions, events and protected environments.
- Go, PostgreSQL 18.7 and Debian 13 images use updated multi-platform digests.
  Both Debian VM images are pinned by SHA-512. The supported PostgreSQL major
  version remains 18. No database upgrade is involved.

## Verification and upgrade boundaries

Use [BUILD.md](../BUILD.md) to reproduce the checks. Run `make deps-check`,
`make vet`, `make test`, `make security-source` and `make security-binaries-all`.
Check both architectures with `make deb-test` and `make test-openvpn`, and
run integration tests only against a disposable PostgreSQL instance.
The AWS fixtures use synthetic data. Live IAM, KMS and EC2 behavior requires
separate validation. The [pre-release Real Okta check](https://github.com/SupiVPN/supivpn/actions/runs/49404130009)
passed on the v0.10.2 release commit.

This toolchain update preserves schema 12, configuration, bound profile
credentials and wrapping keys. Keep the existing keys and profiles. See the
[OpenVPN review](OPENVPN_UPGRADE.md) for daemon compatibility. A toolchain
update alone does not change the OpenVPN versions accepted by the packages.

For rollback, retain the previous SupiVPN and OpenVPN packages and their
configuration. Drain one VPN node at a time and verify readiness and a fresh
bound login before proceeding to the next node.
