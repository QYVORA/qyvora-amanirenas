# Getting Started with AMANIRENAS

Offline mobile app security assessment. AMANIRENAS is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `amanirenas`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/amanirenas` / `go build .`).
2. **Verify the binary** by running `amanirenas version`.
3. **Check available commands** with `amanirenas --help`.
4. **Run your first command (safe example):**
   ```sh
   amanirenas recon assess --sim --profile quick
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
_
  ____ _____ ___  ____ _____  (_)_______  ____  ____ ______
 / __ `/ __ `__ \/ __ `/ __ \/ / ___/ _ \/ __ \/ __ `/ ___/
/ /_/ / / / / / / /_/ / / / / / /  /  __/ / / / /_/ (__  )
\__,_/_/ /_/ /_/\__,_/_/ /_/_/_/   \___/_/ /_/\__,_/____/



  Offline mobile app security assessment framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

amanirenas analyzes offline app profiles and IPA snapshots for metadata, static, configuration, API and secrets risk. Runtime assessment and live device acquisition are not implemented and are refused honestly; nothing here executes app code.

Commands follow the shared tier grammar
amanirenas <tier> <module> [<action>] [target] [flags], where the tier is one of
recon, exploit, or report. Run it with no arguments to print this help;
assessment is one-shot.

Usage:
  amanirenas [flags]
  amanirenas [command]

Examples:
  amanirenas recon assess --sim
```

## Example Output (excerpt)

```text
```
