# DEFILE Live investigation library

The current library contains 15 recorded analysis reports and 17 entries including
completed process and extraction workflows. All device names and filesystems are
fictional educational scenarios. Results come from the existing DEFILE engine;
component/version banners and applet signatures are synthetic. No named component
implementation, vendor firmware, executable or usable credential is distributed.

| Scenario | Compiled ELF variant | Binaries | Heuristic findings |
|---|---|---:|---:|
| Forge industrial gateway · baseline | AArch64 | 4 | 30 |
| Forge industrial gateway · hardened | AArch64 | 4 | 13 |
| Kestrel router · baseline | MIPS32 LE | 3 | 19 |
| Kestrel router · hardened | MIPS32 LE | 3 | 5 |
| Lumen camera · baseline | ARMv7 | 3 | 28 |
| Lumen camera · hardened | ARMv7 | 3 | 11 |
| Relay telemetry hub · Thumb-2 | Thumb-2 | 3 | 27 |
| Harbor edge appliance · baseline | x86_64 | 4 | 31 |
| Harbor edge appliance · hardened | x86_64 | 4 | 13 |
| Drift recovery image · MIPS BE | MIPS32 BE | 2 | 18 |
| Atlas fleet bundle · mixed architectures | Mixed | 6 | 34 |
| Vista advisory review · conditional exposure | x86_64 | 3 | 26 |

Counts above were regenerated with engine `2.8.0+defile.3` after the
[correctness audit](../AUDIT.md). Lower counts reflect corrected false positives,
not manually suppressed findings. The scenarios share authored C source with
compile-time variants; their diversity is in architecture, configuration and
investigation tasks, rather than independent vendor implementations.

Four baseline/hardened pairs show changes in API patterns, permissions, scripts and
configuration. Remaining findings and version correlations stay visible. The mixed
fleet combines different targets rather than representing a single bootable image.
MIPS builds are shared-object code probes built with Clang/LLD; other variants use
GCC executables. No binary or script is executed.

Use the family, architecture and revision filters to choose a scenario. Open its
investigation guide, expand a finding, inspect function or file evidence, then use
the direct paired comparison or Reports downloads. Search also recognizes scenario
topics and related CVE identifiers.

The Vista applicability exercise demonstrates why a version match is only a lead:
packaging, enabled features, linked dependencies and vendor backports can change
applicability. Its curl example names modern zlib, which does not satisfy the very
old-zlib prerequisite in that advisory. Reference context is labelled separately
from actual engine-correlated findings.

[Recording provenance](README.md) · [Scenario source](fixtures/library.json) ·
[C source](fixtures/workbench.c) · [CVE review](cve-review.json) ·
[Recording manifest](data/manifest.json)
