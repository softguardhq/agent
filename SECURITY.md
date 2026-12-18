# Security policy

The agent runs as root inside the kernel's trust boundary, so we treat
vulnerabilities in it seriously.

## Reporting a vulnerability

Please report privately through GitHub:
**Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

Please don't open a public issue for a security problem.

Include what you can: affected version or commit, kernel and distribution,
steps to reproduce, and the impact you see. We'll acknowledge your report
within three working days and keep you updated until it's resolved. We're
happy to credit you in the advisory.

## Supported versions

Security fixes go into the latest release. Upgrade by moving your image tag
or chart version to the new release.

## Scope

In scope: the agent binary, its eBPF programs, the container image, the Helm
chart, the systemd unit and the userspace shields in this repository.

The SoftGuard service itself (the web app, API and ingest service) is out of
scope here, but report it the same way and we'll route it.

## Verifying releases

Release images are built by GitHub Actions in this repository. Each image
carries an SBOM and SLSA build provenance, plus a GitHub attestation you can
check with:

```bash
gh attestation verify oci://ghcr.io/softguardhq/agent:<version> --owner softguardhq
```
