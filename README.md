<p align="center">
  <img src="assets/amanirenas.png" alt="AMANIRENAS" width="240">
</p>

# Amanirenas

> **Offline mobile app security assessment framework.**
> A one-shot CLI for app profile / IPA snapshot analysis:
> metadata, static posture, configuration, API and secrets risk — with no
> runtime execution.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Readiness

**BETA.** Amanirenas analyzes offline mobile profiles and IPA snapshots; live device assessment is not implemented and is refused. Implementation exists for exploration/testing but has not received final production-readiness approval. Its owner classification is `BETA` in the [Product Registry](../../../../knowledge/qyvora-docs/07-products/PRODUCT-REGISTRY.md); shipped implementation and tags do not promote it to `AVAILABLE`.

## Overview

Amanirenas is QYVORA's mobile application security assessment framework
for **offline app profiles and IPA snapshots**. It runs as a one-shot CLI, is
deterministic and offline-first with `--sim`, and produces evidence-backed
findings with transparent risk scoring. Runtime assessment and live
device acquisition are **not implemented and are refused honestly**;
nothing here executes app code.

- **One workflow, one surface** — every assessment runs through the one-shot
  CLI.
- **Deterministic `--sim`** — fixed dataset exercises every rule, no device
  or Xcode required, CI-ready.
- **Offline only** — analyzes only the app profiles / snapshots you
  explicitly provide.
- **Evidence over opinion** — every finding carries the observations that
  produced it; secret values are redacted.
- **Status** — shipped at v0.1.0 (Go 1.26+, MIT).

## Installation

```sh
git clone https://github.com/QYVORA/qyvora-amanirenas.git
cd qyvora-amanirenas
make build
sudo make install          # /usr/local layout (root)
make install-user          # ~/.local layout (no root)
```

Or build the single static binary directly with the Go toolchain:

```sh
go build ./cmd/amanirenas
```

No release assets are published yet; `amanirenas updates` installs release
builds once the first verifiable release exists.

## Quickstart

Full assessment, no input required, deterministic:

```sh
amanirenas assess --sim       # 14 findings, risk 100/100 (critical)
```

Generate a sample app profile and assess it:

```sh
amanirenas profile --sim
amanirenas assess profile.sim.json
```

The interactive console is retired and unavailable in this release. The
per-tool TUI is excluded from builds (`//go:build ignore`) per Decision D1 (2026-12-19): frameworks are one-shot CLIs and the interactive TUI belongs exclusively to qyvora-ai; a bare invocation prints
CLI usage. Use the one-shot commands above.

Machine-readable output:

```sh
amanirenas capabilities -o json
amanirenas assess -o json
amanirenas report -o json
```

## Commands

```
assess        run the analysis pipeline against an app profile or simulation
capabilities  print the machine-readable capability contract
evidence      inspect the latest assessment evidence
findings      inspect the latest assessment findings
profile       generate a deterministic sample app profile
report        render the latest assessment report from disk
rules         list the registered analysis rules
sources       list supported mobile sources and their status
target        manage assessment targets (profile files and simulation)
updates       check for and install verified releases
version       print version and build metadata
```

Global flags: `-o/--output`, `-q/--quiet`, `--no-color`.

## Analysis rules

```
AMN-001  Hardcoded secret in app                        critical
AMN-002  Insecure transport                             critical
AMN-003  Missing certificate pinning                     medium
AMN-004  Legacy WebView usage                            medium
AMN-005  Weak cryptography                              medium
AMN-006  Insecure local data storage                      high
AMN-007  Sensitive data copied to clipboard              medium
AMN-008  Sensitive data in logs                           low
AMN-009  Excessive permissions                           medium
AMN-010  Outdated minimum OS version                      low
AMN-011  Ad-hoc signing without verified distribution    medium
AMN-012  No jailbreak or tamper detection                medium
```

## Capabilities

`amanirenas capabilities` prints the machine-readable contract. The
deliberate boundary: `mobile.runtime` (dynamic runtime assessment) and
live device acquisition are disabled — **offline IPA/profile analysis only,
nothing executes app code**.

## Documentation

- **[`docs/README.md`](docs/README.md) — the documentation index.** It lists what is
  actually written, and names every zero-byte placeholder file explicitly so
  nothing empty is cited as documentation.
- Pipeline stages, analysis rules and risk scoring: the tool's own
  `capabilities` output, `docs/README.md`, and the QYVORA product overview.
- Cross-project contracts: the QYVORA tool output spec and ecosystem doc.

> **Documentation gap.** This repository still has zero-byte placeholder
> files (including `LICENSE` and `NOTICE`). `docs/README.md` names them all.

## Support

See [SUPPORT.md](SUPPORT.md). Report issues on GitHub.

## About QYVORA

**QYVORA is an African cybersecurity company — built in Tamale, Ghana, serving the
whole continent.** Its mission is to build Africa's strongest cybersecurity
ecosystem and develop the talent to run it.

Amanirenas is part of a fourteen-framework open-source offensive security toolkit. The
frameworks are unrestricted free software, published for defenders and researchers
across Africa and beyond.

- Company and services: https://qyvora.org
- All frameworks: https://github.com/QYVORA

## Contact

QYVORA OffSec — Tamale, Ghana
Website: https://qyvora.org · Security/Support: qyvorasec@gmail.com

## License

[MIT](LICENSE)

**Authorized use only.** Analyze app profiles you are authorized to
evaluate; no code is executed and live devices are never acquired.

## CI pre-push checks

Run these from the repository root before pushing (they mirror `.github/workflows/ci.yml`):

```sh
test -z "$(gofmt -l .)"
go vet ./...
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
```

CI needs the repository secret `QYVORA_CI_TOKEN` (fine-grained PAT or GitHub App token with read access to the private QYVORA Go module repositories). Without it the private-module preflight step fails with an explicit message.
