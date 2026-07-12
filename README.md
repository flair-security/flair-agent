# flair-agent

flair-agent is FLAIR's eBPF-based network capture agent for Linux. It captures flows on the host, detects application protocols, and fingerprints TLS handshakes (JA3), then emits `Flow` structs to `flair-core`'s ingest API — it owns capture only, no scoring or UI logic. It's the Linux member of FLAIR's agent family; see the [FLAIR org overview](https://github.com/flair-security/.github) for how the pieces fit together.

**Status:** pre-MVP scaffolding. CI and licensing are wired up, but there's no Go source yet — `flair-agent` is part of FLAIR's initial MVP scope (agent + `flair-core` + `flair-ui`), currently in progress.

## Stack

- Go 1.24+, C, eBPF (libbpf)
- Linux kernel >= 5.15
- Runtime capabilities: `CAP_NET_ADMIN`, `CAP_BPF` (or `CAP_SYS_ADMIN` on older kernels)

## Getting started

```bash
# Build (Linux only — eBPF programs require Linux)
go build ./...

# Unit tests (no kernel required)
go test ./...

# Integration tests (requires Docker + Linux kernel >= 5.10)
go test -tags integration ./...

# eBPF compilation (requires clang + libbpf-dev)
make ebpf

# Full local stack (agent + flair-core + flair-ui)
docker compose -f docker-compose.dev.yml up

# Linter
golangci-lint run ./...
```

## Documentation

Docs live in [flair-docs](https://github.com/flair-security/flair-docs) — the docs site itself is still under construction.

## Contributing

See the org-wide [CONTRIBUTING.md](https://github.com/flair-security/.github/blob/main/CONTRIBUTING.md).

## Security

See the org-wide [SECURITY.md](https://github.com/flair-security/.github/blob/main/SECURITY.md) for how to report vulnerabilities.

## License

GNU General Public License v3.0. FLAIR's intent for the agents and `flair-core` is GPL v3 with an internal-use exception (so running FLAIR inside your own org never triggers copyleft obligations), but that exception clause hasn't been drafted yet — the [LICENSE](LICENSE) file here is plain, unmodified GPLv3 until it lands, as noted at the top of the file itself.
