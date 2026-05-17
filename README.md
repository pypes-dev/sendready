# sendready

Free, open-source CLI that tells you whether your domain is actually ready to start cold-email outreach — before you burn it.

`sendready` runs the same DNS authentication and email-deliverability checks that big-mailbox-provider reputation systems run against you (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, and more in upcoming milestones), grades each one, and tells you what to fix.

## Status

Pre-release. M1 ships the DNS authentication module surface and a minimal CLI. See [milestones](#milestones).

## Install

```sh
go install github.com/pypes-dev/sendready/cmd/sendready@latest
```

Requires Go 1.22+.

## Usage

```sh
sendready check gethiringfunnel.com
sendready check gethiringfunnel.com --json
```

## Milestones

- **M1 (this release)** — DNS authentication checks: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI. Minimal CLI surface.
- **M2** — Infra checks (MX, rDNS/PTR, STARTTLS, subdomain hygiene) + A–F report card output.
- **M3+** — Reputation scoring, blocklist lookups, content hygiene.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE) © Pypes LLC
