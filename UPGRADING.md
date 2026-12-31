# Upgrading DEFILE

Use this guide when updating an existing DEFILE Full installation. New installations
should start with the [README](README.md#install-defile-full). Existing stored reports and API routes remain readable. Corrected detections can
change finding classes, identities and counts on a new scan.

## Back up and stop

Finish or cancel active jobs before stopping the service. Incomplete scans are not
resumable. With the service stopped, back up the complete data directory: accounts,
`reports.db`, any WAL/SHM files, `ai.key` and its backups, triage state and audit
history, job directories and uploads. Keep the database and provider encryption
key together. Retain external analysis targets needed for later file previews.

Keep the previous executable and a stopped-state backup for rollback. Do not merge
databases, keys or job directories from different installations.

## Update the engine and service

Use your existing DEFILE virtual environment, or create a fresh one following the
installation guide when moving from an older renamed installation. From the updated
source directory with the intended environment active:

```bash
python3 -m pip install --upgrade -e .
python3 -m defile.cli --help
cd service
go build -o defile-service .
./defile-service -core .. -data /absolute/path/to/existing/data -addr 127.0.0.1:8080
```

Pass the **same absolute data directory** used before the update. The launcher
`sh service/start.sh` uses `service/.data`; a direct `-data ./.data` invocation
resolves from the current working directory. Verify the startup `data dir:` line.

Use `defile-service`, `defile` and `python3 -m defile.cli` in process managers
and integrations. Progress consumers should parse the `@@DEFILE@@` event prefix.
No parallel legacy package or CLI alias is installed by DEFILE.

## Settings and existing state

Use `DEFILE_MORIA` and `DEFILE_DISABLE_CVE_BIN_TOOL` for production configuration.
Read-only legacy environment aliases remain accepted when the corresponding
DEFILE variable is absent. Explicit current values win, including empty strings.
Developer opt-ins are `DEFILE_GHIDRA_TEST` and `DEFILE_CVE_BIN_TOOL_TEST`.

Without `-data`, the service prefers an existing `defile-service` temporary
directory. When absent, a recognized legacy default containing installation state
is reused in place. Nothing automatically moves, merges or re-encrypts private
data. Prefer an explicit persistent `-data` path.

New data directories use owner-only permissions (0700). For an existing dedicated
directory, its owner can run `chmod 700 /absolute/path/to/existing/data`.
Do not apply this to a shared system directory. Reports and extracted evidence
may contain secrets even when provider keys are encrypted.

At the same browser origin, a one-time compatibility script copies existing
theme, display name, grouping, keywords, username and token into missing
`defile-*` keys. Current preferences win; a marker prevents an old token from
returning after logout. Old preferences remain available for rollback, while
obsolete language keys are removed. Different origins cannot share this migration.

The current custom-rule schema is `defile-secret-rules/1`. Historical labels
remain readable because the loader consumes compatible rule fields without
rejecting the older label. Stored evidence and historical identities stay intact.

The engine/package version is `2.8.0+defile.3`. Resubmission invalidates dedup
entries from earlier engine versions and runs a full scan. Historical reports,
filenames, extracted strings, triage decisions and saved narratives are preserved.
Rebuild and restart the service after updating the package. The correctness audit
changes cross-binary provider identities and reclassifies command-provider review
findings; review saved triage against new findings rather than assuming an old
decision applies. See [AUDIT.md](AUDIT.md).

## Compatibility implementation

| Area | Source |
|---|---|
| Legacy environment aliases | `defile/compat.py` |
| Previous default runtime discovery | `service/legacy_data.go` |
| Browser preference migration | `service/web/compat-storage.js`, `html/compat-storage.js` |
| Compatibility regressions | `tests/test_migration.py`, `tests/web_migration.test.mjs`, `service/legacy_data_test.go` |

These identifiers support existing installations; current commands, documentation,
reports and application branding use DEFILE. Distribution notices are in
[LICENSE](LICENSE) and [NOTICE](NOTICE).
