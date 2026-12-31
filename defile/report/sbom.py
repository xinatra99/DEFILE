"""FR-REP-2 / FR-INV-5: software bill-of-materials in CycloneDX 1.5 JSON.

Aggregates the components detected across all analyzed binaries (same extractor
that feeds CVE correlation) and attaches any correlated CVEs as vulnerabilities.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..model import AnalysisReport, SEVERITY_RANK
from ..vuln.cve import extract_sbom


def render_cyclonedx(report: AnalysisReport) -> str:
    # Deduplicate components across binaries by (name, version).
    components: dict[tuple[str, str], dict] = {}
    for b in report.binaries:
        for comp in extract_sbom(b):
            components.setdefault(
                (comp.name, comp.version),
                {
                    "type": "library",
                    "name": comp.name,
                    "version": comp.version,
                    "bom-ref": f"{comp.name}@{comp.version}",
                    "purl": f"pkg:generic/{comp.name}@{comp.version}",
                },
            )

    # Include pipeline components such as the kernel and external-scanner
    # inventory, not just identities recovered by the small banner matcher.
    for comp in report.components:
        components.setdefault((comp.name, comp.version), {
            "type": "operating-system" if comp.name == "linux_kernel" else "library",
            "name": comp.name, "version": comp.version,
            "bom-ref": f"{comp.name}@{comp.version}",
            "purl": f"pkg:generic/{comp.name}@{comp.version}",
        })
    for comp in components.values():
        comp["properties"] = [{"name": "defile:identity:method", "value": "heuristic-component-identification"}]

    # One vulnerability per CVE with unique references and deduplicated targets.
    # Repeating a banner in 101 binaries is not 101 distinct CVEs, and a
    # vulnerability must not reuse its component's bom-ref.
    component_refs = {comp["bom-ref"] for comp in components.values()}
    grouped = {}
    for f in report.findings:
        if not f.cve_ids:
            continue
        for cve in f.cve_ids:
            entry = grouped.setdefault(cve, {"findings": [], "targets": set()})
            entry["findings"].append(f)
            if f.component in component_refs:
                entry["targets"].add(f.component)
            else:
                evidence_paths = {e.binary for e in f.evidence}
                for comp in report.components:
                    if cve in comp.cve_ids and (f.component in comp.binaries or evidence_paths.intersection(comp.binaries)):
                        entry["targets"].add(f"{comp.name}@{comp.version}")
    vulns = []
    for cve, entry in sorted(grouped.items()):
        findings = entry["findings"]
        priority = max(findings, key=lambda f: SEVERITY_RANK[f.severity]).severity.value
        vulnerability = {
            "id": cve, "bom-ref": "vulnerability:" + cve,
            "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + cve},
            "ratings": [{"source": {"name": "DEFILE detector priority"}, "method": "other",
                         "severity": "informational" if priority == "info" else priority}],
            "description": "\n\n".join(dict.fromkeys(f.description for f in findings if f.description)),
            "analysis": {"state": "in_triage", "detail": "Heuristic correlation candidate; exact build, prerequisites and vendor patches require analyst validation. Review priority is not a CVSS score."},
            "properties": [{"name": "defile:finding:ids", "value": ",".join(sorted({f.id for f in findings}))}],
        }
        if entry["targets"]:
            vulnerability["affects"] = [{"ref": ref} for ref in sorted(entry["targets"])]
        else:
            vulnerability["properties"].append({"name": "defile:target:resolution", "value": "No component association established from recorded evidence"})
        vulns.append(vulnerability)

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "defile", "name": "defile", "version": report.tool_version}],
            "component": {"type": "firmware", "name": report.target},
        },
        "components": list(components.values()),
        "vulnerabilities": vulns,
    }
    return json.dumps(doc, indent=2)
