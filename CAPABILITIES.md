# DEFILE capabilities and verification

DEFILE is Austin BC's personal firmware security engineering project. It combines
a Python static-analysis engine, an authenticated Go service and a browser
investigation workbench. This guide describes the current implementation and the
scope of its recorded verification.

[Project overview](README.md) · [Setup](ENVIRONMENT.md) ·
[First investigation](USAGE.md) · [Release evidence](RELEASE.md)

## Analysis and evidence

Python paths below are relative to `defile/`. A finding is an investigation
lead with evidence and confidence; it does not prove exploitability.

| Capability | Implementation | Verification and limits |
|---|---|---|
| Single ELF and extracted filesystem analysis | `pipeline.py`, `loader/elf.py` | Compiled x86-64 fixtures, directory scans and real local ELF analysis exercised. |
| ELF metadata and mitigations | `loader/elf.py`, `re/mitigations.py` | Symbols, imports, libc and NX/canary/RELRO/PIE/FORTIFY metadata checked. An absent mitigation is not by itself a vulnerability. |
| Disassembly and function recovery | `re/disasm.py`, `model.py` | x86-64 analysis tested; actual ARMv7/Thumb-2, AArch64 and MIPS LE/BE educational ELF recordings checked. Four separate GNU cross-compiler regression cases remain skipped. Sample binaries are not executed. Stripping and missing metadata limit recovery. |
| Unsafe calls and heuristic data flow | `vuln/dangerous_funcs.py`, `vuln/taint.py`, `vuln/crossbinary.py` | Regression-tested evidence and name-based compatible-library candidates; loader dependency resolution and argument flow are not established. Analyst review required. Dynamic emulation and an angr execution backend are not implemented. |
| Filesystem and configuration checks | `fs/hardening.py`, `vuln/config_audit.py` | Native Linux permissions, configuration evidence and special-file handling tested. Public certificates are distinguished from private-key material. |
| Sensitive material and signatures | `inventory/secrets.py`, `rules/engine.py`, `data/secret_rules.json` | Rule matching, redacted evidence and certificate inventory checked. Optional YARA exercised with a harmless custom rule; no bundled YARA pack is implied. |
| Script and embedded-system inventory | `scripts/shell.py`, `scripts/langs.py`, `inventory/` | Shell/script checks, BusyBox/startup metadata, strings, components and static service inference. Inferred ports are not network probes. |
| Version and CVE correlation | `vuln/cve.py`, `vuln/cve_bin_tool.py` | Bundled references and scanner failure/coverage reporting checked. A populated external advisory feed was not exercised; version banners can be misleading. |
| Firmware extraction | `ingest/__init__.py`, external Moria | Real tar extraction and nested-region regression fixtures tested. Every supported image/filesystem format has not been exercised. |
| Structured exports | `report/json_report.py`, `report/markdown_report.py`, `report/sbom.py` | JSON/Markdown checked against recordings; all 15 Live CycloneDX 1.5 SBOMs schema-validated with unique and resolved references. SPDX and PDF exports are not implemented. |

## Service and investigation workbench

| Workflow | Implementation | Verified scope |
|---|---|---|
| Queued analysis and progress | `service/job.go`, `service/api.go` | Real uploaded ELF scan, CLI worker, completed SSE stream and job persistence. |
| Job control | `service/job.go` | Process-group pause/resume/stop and interruption reconciliation. Incomplete scans are not resumable. |
| Accounts and sessions | `service/auth.go`, `service/captcha.go`, `service/api.go` | Fresh generated account, CAPTCHA login, password change, failed-login lockout, expiry/logout and unauthorized-request rejection. Public signup and email recovery are not implemented. |
| Persistence and triage | `service/reportdb.go`, `service/triage.go` | Reports, job state, saved triage/history and provider configuration survive restart; runtime remains private. |
| Report and filtered exports | `service/api.go`, `service/markdown_triage.go` | Three authorized report formats and frontend filter/query contracts; Markdown includes current triage. |
| Evidence investigation | `service/web/workbench.js`, `service/web/index.html` | Findings, binary/function inspection, inventories, strings, file previews, comparison and context-preserving return. No standalone interactive call-graph viewer. |
| Optional AI investigation | `service/ai_provider.go`, `service/ai_agent.go`, `service/ai_api.go` | Local protocol simulators cover configuration, streaming, tools, errors and persistence. Real remote-provider inference was not exercised. |
| Installation continuity | `defile/compat.py`, `service/legacy_data.go`, browser compatibility scripts | Existing environment aliases, default runtime locations and browser preferences remain readable. Current naming uses DEFILE. |

The authenticated service processes local evidence. Exposing Full publicly needs
its own deployment review; the published Live site has no Full execution backend.

## Full and Live

Full runs the engine and configured tools on a self-hosted Linux/macOS system;
Windows uses WSL2. The tested clean Full installation used Linux on WSL2 with a
native Linux runtime. Native macOS execution was not verified.

Live is a static interactive edition built from `demo/` and the shared frontend.
Its sample findings, evidence, extraction regions and process events are sanitized
recordings from educational inputs. Search, filters, pagination, comparison,
previews and exports operate on those records locally. Ghidra pseudocode and AI
notes are labelled authored illustrations; CVEs are curated references. No upload,
new analysis, inference or persistent server mutation runs in Live.

## Current correctness audit — 2026-12-31

Engine `2.8.0+defile.3`: **83 Python tests passed, 6 skipped**; **102 Go test
results passed**, with build/vet passing; **38 JavaScript tests passed**, with a
successful Live build/privacy check. All 15 recorded SBOMs passed the official
CycloneDX 1.5 JSON schema and reference-integrity checks. See [AUDIT.md](AUDIT.md)
for fixes, exact skip reasons and limits. The current `npm run test:live` includes
the comparison and SBOM regressions.

## Historical release verification

The [release report](RELEASE.md) records the clean-install environment and results:

- Python: **73 passed, 8 skipped**.
- Go: **102 test results passed**, with build and vet passing.
- JavaScript/Live: **22 passed**, plus a successful independent build/privacy check.
- Production smoke checks: sample search, finding/evidence navigation and return,
  original-versus-hardened comparison, and report access.

These are recorded release results, not a claim that every suite was rerun for
each documentation edit. The eight Python skips cover six cross-compiler cases,
live Ghidra and a populated external CVE database. CUDA/GPU execution, native macOS,
remote AI providers and exhaustive firmware-format coverage remain unverified.

## Expanded Live library — 2026-12-31

Twelve additional scenarios were compiled and recorded with the existing engine.
Their real ELF variants cover x86-64, ARMv7, Thumb-2, AArch64 and MIPS32 LE/BE;
MIPS probes use Clang/LLD shared objects. This adds recorded architecture evidence
without claiming that all separate cross-compiler regression fixtures or native
platforms were exercised.

Live now exposes 15 analysis reports and 17 sample/workflow entries, family and
architecture filters, four baseline/hardened pairs and scenario investigation guides.
Its curated catalogue contains 18 distinct public CVEs across eight components.
Reference-only entries are excluded from engine correlation; actual synthetic-banner
matches retain their applicability limits. See [sample provenance](demo/README.md).

The initial library expansion frontend/data suite had **35 passing tests**, including export identity,
recorded architecture metadata, correlation boundaries, composed filters, clean
navigation, comparison and edition isolation. Those were the expansion results; the later correctness-audit results above
supersede them for the current source.

## Development checks

From the DEFILE directory, using the documented toolchains:

```bash
npm ci --ignore-scripts
npm run build
node --test tests/*.test.mjs
. .venv/bin/activate
python3 -m pip install pytest
python3 -m pytest tests -q
cd service
go test ./...
go vet ./...
```

Optional-integration skips must remain explicit. Historical differential tools are
retained under `scripts/` for regression analysis; they do not run during ordinary
builds and do not fetch a baseline automatically. Runtime data and validation
artifacts stay outside source distributions and the public static output.

## Distribution

The Git source checkout, editable Python installation and separately built Go
service are the verified Full distribution. A Python wheel is the analysis package,
not a standalone server installer. External tools and dependencies keep their own
identities and licenses. Distribution notices remain in [LICENSE](LICENSE) and
[NOTICE](NOTICE).
