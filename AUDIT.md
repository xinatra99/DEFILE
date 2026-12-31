# DEFILE correctness and public-evidence audit

Date: **2026-12-31**. Engine/package: **2.8.0+defile.3**.
Scope: detection correctness, recorded samples, comparison, CVE metadata,
export integrity and public wording. This is a project-maintainer audit, not an
independent penetration test or certification.

## Corrected issues

| Issue | Correction |
|---|---|
| Identically named local functions could be connected across unrelated executables/architectures | Cross-binary edges now require an unresolved import and matching shared-library export, architecture, bitness and byte order. Provider identity is included in evidence. These remain name-based candidates, not verified loader bindings or argument flow. |
| Normal configuration files and separate SSH providers could be labelled as backdoors | Only regular ELF/executable-script command providers in bin/sbin locations are considered against actual BusyBox reference names. Findings are low-priority command-provider review; a mixed utility installation alone is not backdoor evidence. |
| Stripped PIEs could be treated as libraries; absent stack metadata could imply NX disabled | PIE classification uses interpreter/DF_1_PIE evidence, not a main symbol. ET_DYN alone is insufficient. Missing GNU_STACK is unknown. |
| Configured native service ports could disagree with displayed defaults | Supported lighttpd, sshd and dnsmasq configuration directives are read before fallback defaults. Fixture startup arguments were corrected. These are static observations, not network probes. |
| Repeated CVEs produced duplicate/dangling CycloneDX references | CVEs are aggregated with unique vulnerability references and resolved inventory targets; report components such as the kernel are included. Candidates remain in triage. |
| Live comparison could miss changed functions with identical sizes/call names | Compare recovered function fingerprints. A missing fingerprint is conservatively modified, not verified unchanged. |
| An inclusive advisory range was represented by an invented exclusive fixed version | Support explicit inclusive upper bounds and reject reference-only rows from correlation. Review priority and applicability are exposed separately. |
| Labels overstated what static observations prove | API calls require review; applet strings are name matches, not a build manifest. Removed findings are absent from B, not proof of a fix. Recorded checker names are not advisory coverage. |
| Recording refresh required a special mount even on ordinary Linux | Probe Unix mode preservation instead; WSL still needs storage that preserves the inspected modes. |

All 15 analysis reports, matching JSON/Markdown/SBOM exports and applicable charts
were regenerated from the corrected engine. No findings were manually removed to
improve the totals. For example, Forge baseline/hardened now has **30/13** leads
and Harbor has **31/13**. The [library table](demo/LIBRARY.md) lists current counts.
Source hashes, compiler commands, tool versions and report hashes are recorded in
the [manifest](demo/data/manifest.json).

## Executed verification

| Check | Result |
|---|---|
| Python suite, including eight new correctness regressions | **83 passed, 6 skipped** |
| Go suite | **102 test results passed; no skips or failures** |
| Go vet and service build | Passed |
| JavaScript suite, including three comparison/SBOM regressions | **38 passed** |
| Live static build and privacy/edition checks | Passed |
| All recorded CycloneDX 1.5 exports | **15 passed** official JSON schema validation, unique-reference and resolved-target checks |
| Recording generation | All 15 reports generated with the corrected engine; fixture binaries and scripts never executed |

Checks ran under Linux/WSL2 with native Linux temporary storage. Python
special-device fixtures require device-node privileges; the successful suite ran
with those privileges. Recording generation ran as an ordinary user. Go tests
used native temporary storage to preserve permissions. Both suites had real
Moria available; external CVE scanning was deliberately disabled for recordings.

Six Python skips remain explicit: two cases require mips-linux-gnu-gcc, two
require arm-linux-gnueabi-gcc, one requires opt-in live Ghidra, and one requires a
populated external CVE database. Separate recorded MIPS probes use Clang/LLD;
ARMv7/Thumb-2 probes use the hard-float compiler. Those recordings do not turn the
skipped GNU regression cases into passes. Native macOS, CUDA, remote AI inference,
every extraction format and a fresh Full installation were not rerun in this audit.
The [earlier release report](RELEASE.md) remains historical installation evidence.

## Interpretation boundaries

- The library has 15 analysis reports and 17 entries, including two workflow
  records. Twelve diverse scenarios share one authored C source with compile-time
  variants, architectures and different filesystem configurations. They are
  educational fixtures, not vendor firmware or independent component implementations.
- Synthetic component banners exercise version correlation. They do not reproduce
  the named CVEs or establish vulnerable code, features, dependencies or backports.
  Eighteen reviewed CVE references across eight components are a dated snapshot,
  not comprehensive or synchronized intelligence.
- Severity is detector review priority, not CVSS. Confidence is an uncalibrated
  evidence score, not a probability. API use, permissions and symbol reachability
  require contextual review before a vulnerability claim.
- Function fingerprints use a coarse instruction histogram. Operand-only changes
  and instruction reordering can escape that fingerprint; it is not semantic
  equivalence. Removed findings and lower hardened counts do not prove remediation.
- BusyBox inventory is based on extracted name strings. Incidental matches and
  missing/stripped names prevent treating it as a complete build configuration.
- Live serves immutable recordings with no analysis backend. Its Ghidra pseudocode
  and AI notes are labelled authored illustrations. Full offers optional headless
  Ghidra enrichment, but this audit did not run live decompilation or AI inference.

Updating Full requires reinstalling the engine, rebuilding/restarting the service
and retaining the existing private data directory. Existing reports and triage
remain stored; corrected findings can have different identities or classes on a
new scan. See [UPGRADING.md](UPGRADING.md). Required distribution notices and
compatibility identifiers are retained.
