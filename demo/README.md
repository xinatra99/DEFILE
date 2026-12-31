# DEFILE Live sample provenance

Live shares DEFILE Full's investigation workbench. Its immutable static adapter
supports navigation, search, family/architecture/revision filters, pagination,
comparison, evidence previews and report downloads. It never connects to Full.

## Sample library

The library contains **15 recorded analysis reports** and **17 entries** including
the retained extraction and process-log workflows. Twelve new scenarios cover
industrial gateways, network routers, IP cameras, telemetry hubs, edge appliances,
recovery environments, a mixed-architecture collection and an advisory-applicability
exercise. Four baseline/hardened pairs were compiled and analyzed independently.

Actual compiled ELF fixtures cover x86-64, ARMv7, Thumb-2, AArch64, MIPS32 little
endian and MIPS32 big endian. The MIPS probes are ELF shared objects built with
Clang/LLD; they are code-analysis fixtures, not bootable device images. The mixed
fleet is a collection of different targets, not one deployable firmware image.

See [library guide](LIBRARY.md), [scenario specification](fixtures/library.json),
[C fixture](fixtures/workbench.c) and [recording manifest](data/manifest.json).
The original 5/1-finding pair and 101-copy pagination corpus remain under Foundations.

## Evidence and boundaries

All scenarios are project-authored educational C/filesystem fixtures. Component
versions and applet names are deliberate synthetic signals; the named BusyBox,
OpenSSH, Sudo and other implementations are not bundled. Standard toolchain runtime
dependencies are not distributed. Compiled fixtures and scripts are never executed.
No vendor firmware, private reports, runtime data or usable credentials are shipped.

The existing engine generated the reported findings, function metadata, service
inferences, applet inventory and file evidence. Finding counts measure heuristic
leads, not proven vulnerabilities. Shell/CGI examples are static fixtures; no server,
payload or network interaction is started. All example endpoints use reserved
documentation addresses or example.invalid domains.

Version/banner matching does not establish that vulnerable code, required applets,
linked dependencies or vendor packaging exist. The library guide distinguishes
actual matched candidates from additional advisory context. Hardened fixtures reduce
selected risky patterns and permissions; remaining findings and CVE candidates are
preserved rather than hidden.

Moria's retained extraction record contains genuine regions from the educational
gzip/tar archive. The process-log entry shows actual completed events labelled
Recorded. No running job or artificial progress is simulated.

## CVE snapshot

The [reviewed reference set](curated-cves.json) contains **18 distinct CVEs across
eight components**, reviewed on **2026-12-31**. [Review metadata](cve-review.json)
records public sources, source-update dates, conservative affected-version choices
and applicability conditions. This is a curated snapshot, not a synchronized feed.

The extended recorder supplies the reviewed subset to the existing version
correlation stage without changing the engine. Rows marked `reference_only` are
excluded from that correlation. OpenSSH, Sudo, curl, libxml2, libarchive and
packaging-specific examples are analyst context, not invented scanner detections.
A generic BusyBox version is insufficient to establish an Alpine packaging flaw;
the curl example also demonstrates a dependency prerequisite that is absent.

Ghidra pseudocode remains an explicitly authored illustration tied to a known
fixture function. Ghidra was not run. AI investigation notes are authored,
sample-specific evidence-reading examples; no provider/model inference occurs.
Uploads, new analysis, triage persistence, administration and external requests
remain unavailable in Live. Appearance/dictionary changes stay in session storage.

## Refresh recordings

Use Linux/WSL with the DEFILE virtual environment active and a native Linux
filesystem mounted at `.tools/local-runtime`. This checkout uses a workspace-local
ext4 recording image; do not record permission findings on a Windows filesystem.

The extended library needs GCC, `gcc-aarch64-linux-gnu`,
`gcc-arm-linux-gnueabihf`, Clang and LLD. Moria is needed only to refresh the
original extraction sample. These tools are recording dependencies, not build or
public-hosting dependencies.

```bash
# Optional: regenerate the original foundations/extraction records first.
export DEFILE_MORIA=/absolute/path/to/moria
python3 scripts/record-demo.py

# Extend the existing recorded dataset with all diverse scenarios.
python3 scripts/record-library.py
npm run build
npm run test:live
```

The recorder hashes inputs before and after analysis, sanitizes private paths,
assigns public evidence-based IDs and emits matching JSON, Markdown and CycloneDX.
Manifest entries include compiler versions, architecture, input/report hashes and
the reviewed CVE snapshot hash. Private binaries stay in excluded recording storage.

Review sources, provenance and generated content before redistribution. Normal
static builds need only the pinned Node/npm toolchain, with no Python, compiler,
CVE database or paid provider. Public runtime needs only static hosting.
