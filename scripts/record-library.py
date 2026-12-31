"""Record diverse project-authored sample trees with DEFILE's existing engine.

Run on Linux/WSL from the DEFILE environment. Fixtures are compiled but never
executed. Public records contain synthetic banners, not third-party libraries.
The reviewed demo CVE snapshot is supplied to the existing correlation stage;
reference-only advisories never become generated findings.
"""
from collections import Counter
from pathlib import Path
from _recording_workspace import ensure_posix_workspace
from unittest.mock import patch
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ['DEFILE_DISABLE_CVE_BIN_TOOL'] = '1'
from defile.pipeline import analyze
from defile import __version__
from defile.report.json_report import to_json_str
from defile.report.markdown_report import render_markdown
from defile.report.sbom import render_cyclonedx
from defile.report.piechart import render_dir_pie_chart

WORK = ROOT / '.tools/local-runtime/library-recording'
OUT = ROOT / 'demo/data'
SPEC = ROOT / 'demo/fixtures/library.json'
PUBLIC_NOTICE = ('Recorded engine heuristics over project-authored fixtures. '
                 'Component banners and applet names are synthetic; third-party '
                 'software and CVE implementations are not bundled. A version '
                 'match is not proof of applicability or exploitability.')

def clean(value, source, public):
    if isinstance(value, str):
        value = value.replace(str(source), public).replace(str(WORK), 'samples')
        value = re.sub(r'/usr/lib/gcc/[^\s"\']+', 'compiler-runtime', value)
        value = re.sub(r'/usr/(?:aarch64|arm|mips)[^\s"\']*/(?:include|lib)[^\s"\']*', 'cross-toolchain', value)
        return value
    if isinstance(value, list):
        return [clean(x, source, public) for x in value]
    if isinstance(value, dict):
        return {k: clean(v, source, public) for k, v in value.items()}
    return value

def put(source, relative, content, mode=0o644):
    target = source / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding='utf-8')
    target.chmod(mode)

def compile_fixture(source, binary):
    target = source / binary['path']
    target.parent.mkdir(parents=True, exist_ok=True)
    arch = binary['arch']
    compiler = {'x86_64': 'gcc', 'ARMv7': 'arm-linux-gnueabihf-gcc',
                'Thumb-2': 'arm-linux-gnueabihf-gcc', 'AArch64': 'aarch64-linux-gnu-gcc',
                'MIPS32 LE': 'clang', 'MIPS32 BE': 'clang'}[arch]
    args = [compiler, '-O0', '-g0', '-fno-builtin', '-fno-inline',
            '-DCOMPONENT_BANNER=' + json.dumps(binary.get('banner', 'DEFILE educational controller')),
            '-DAPPLET_NAMES=' + json.dumps('\0'.join(binary.get('applets', [])) + '\0').replace('\\u0000', '\\0')]
    if arch.startswith('MIPS'):
        args += ['--target=' + ('mipsel-linux-gnu' if arch.endswith('LE') else 'mips-linux-gnu'),
                 '-march=mips32', '-mabi=32', '-fuse-ld=lld', '-nostdlib', '-shared',
                 '-Wl,--hash-style=sysv', '-Wl,-z,noexecstack', '-fPIC', '-fno-stack-protector']
    else:
        args += (['-DHARDENED', '-fstack-protector-strong', '-fPIE', '-pie', '-Wl,-z,relro,-z,now']
                 if binary.get('hardened') else ['-fno-stack-protector', '-fno-pie', '-no-pie'])
        if arch == 'Thumb-2':
            args += ['-mthumb', '-march=armv7-a', '-mfpu=vfpv3-d16']
        elif arch == 'ARMv7':
            args += ['-marm', '-march=armv7-a', '-mfpu=vfpv3-d16']
    if binary.get('hardened') and arch.startswith('MIPS'):
        args += ['-DHARDENED', '-Wl,-z,relro,-z,now']
    args += [str(ROOT / 'demo/fixtures/workbench.c'), '-o', str(target)]
    subprocess.run(args, check=True, capture_output=True, text=True)
    target.chmod(0o755)
    return {'path': binary['path'], 'architecture': arch,
            'compiler': subprocess.check_output([compiler, '--version'], text=True).splitlines()[0],
            'command': [compiler, *args[1:-3], 'demo/fixtures/workbench.c', '-o', binary['path']],
            'source_sha256': hashlib.sha256((ROOT / 'demo/fixtures/workbench.c').read_bytes()).hexdigest(),
            'format': 'ELF shared object' if arch.startswith('MIPS') else 'ELF executable',
            'executed': False}

def summary(report):
    fields = ['target', 'tool_version', 'generated_at', 'kernel_version', 'arch_summary',
              'endian_summary', 'file_count', 'firmware_size', 'cert_count',
              'rsa_cert_count', 'dir_breakdown', 'dir_chart_renderer']
    result = {k: report[k] for k in fields}
    result.update({k: len(report[k]) for k in ['binaries', 'scripts', 'findings', 'components']})
    result['by_severity'] = dict(Counter(f['severity'] for f in report['findings']))
    result['by_vuln_class'] = dict(Counter(f['vuln_class'] for f in report['findings']))
    result['cve_count'] = len({c for f in report['findings'] for c in f['cve_ids']})
    result['service_count'] = len(report['services'])
    result['open_port_count'] = len({p for s in report['services'] for p in s.get('ports', [])})
    return result

def main():
    ensure_posix_workspace(WORK.parent)
    WORK.mkdir(parents=True, exist_ok=True)
    specifications = json.loads(SPEC.read_text())
    references = json.loads((ROOT / 'demo/curated-cves.json').read_text())
    correlation = {component: [e for e in entries if not e.get('reference_only')]
                   for component, entries in references['curated'].items()}
    data = json.loads((OUT / 'data.json').read_text())
    manifest = json.loads((OUT / 'manifest.json').read_text())
    generated_ids = {s['id'] for s in specifications['samples']}
    data['jobs'] = [j for j in data['jobs'] if j['id'] not in generated_ids]
    manifest['samples'] = [s for s in manifest['samples'] if s['id'] not in generated_ids]
    jobs = []
    for sample in specifications['samples']:
        ident = sample['id']
        source = WORK / ident / 'rootfs'
        if source.exists():
            if not source.resolve().is_relative_to(WORK.resolve()):
                raise RuntimeError('Recording path escaped workspace runtime')
            shutil.rmtree(source)
        source.mkdir(parents=True)
        builds = [compile_fixture(source, b) for b in sample['binaries']]
        for file in sample['files']:
            put(source, file['path'], file['content'], int(file.get('mode', '644'), 8))
        put(source, 'usr/share/DEFILE-SAMPLE.txt', PUBLIC_NOTICE + '\n' + sample['purpose'] + '\n')
        for link, dest in sample.get('symlinks', {}).items():
            target = source / link
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(dest)
        inputs = {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in source.rglob('*') if p.is_file() and not p.is_symlink()}
        progress = []
        with patch('defile.vuln.cve.load_db', return_value=correlation):
            report = analyze(str(source), progress=lambda e: progress.append(dict(e, time=datetime.datetime.now(datetime.timezone.utc).isoformat())))
        assert inputs == {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in source.rglob('*') if p.is_file() and not p.is_symlink()}
        public = 'samples/' + ident
        raw = clean(json.loads(to_json_str(report)), source, public)
        raw['demo_provenance'] = dict(recorded=True, educational_fixture=True,
                                      synthetic_version_banners=True, notice=PUBLIC_NOTICE,
                                      cve_snapshot_sha256=hashlib.sha256((ROOT / 'demo/curated-cves.json').read_bytes()).hexdigest(),
                                      cve_reviewed_at=references['reviewed_at'], binaries_executed=False)
        for finding in raw['findings']:
            finding['id'] = hashlib.sha256(json.dumps([finding['rule'], finding['component'], finding['title'], finding['evidence']], sort_keys=True).encode()).hexdigest()[:16]
            finding['triage'] = 'new'
        # Assign public IDs by record order, not a global text replacement: the
        # engine's coarse cross-binary fingerprints may repeat across distinct
        # candidate paths, while the sanitized public evidence IDs are unique.
        for original, public_finding in zip(report.findings, raw['findings']):
            original.id = public_finding['id']
        metadata = {k: sample[k] for k in ['family', 'architecture', 'purpose', 'topics', 'revision', 'related_cves', 'investigation']}
        metadata.update(compare_with=sample.get('compare_with', ''), provenance='Engine recording · synthetic fixture', builds=builds)
        metadata['matched_cves'] = sorted({cve for finding in raw['findings'] for cve in finding['cve_ids']})
        data['reports'][ident] = {'report': raw, 'summary': summary(raw), 'label': sample['label'],
                                  'origin': PUBLIC_NOTICE, 'sample': metadata}
        for entry in raw['files']:
            p = source / entry['path'].removeprefix(public + '/')
            if entry['kind'] not in ('binary', 'symlink') and p.is_file() and p.stat().st_size < 128000:
                data['previews'][entry['path']] = {'path': entry['path'], 'content': p.read_text(errors='replace'), 'truncated': False}
        jobs.append(dict(id=ident, target=public, label=sample['label'], sample=metadata,
                         kind='analyze', status='completed', progress=100, stage='done',
                         detail='Recorded educational analysis', findings=len(raw['findings']),
                         binaries=len(raw['binaries']), high_crit=sum(f['severity'] in ('high', 'critical') for f in raw['findings']),
                         created_at=raw['generated_at'], finished_at=raw['generated_at'],
                         log=clean(progress, source, public), cache_hit=False))
        report.target = public
        render_dir_pie_chart(report.dir_breakdown, str(OUT / (ident + '.png')))
        (OUT / (ident + '.json')).write_text(json.dumps(raw, indent=2) + '\n')
        md = clean(render_markdown(report), source, public)
        sbom = clean(render_cyclonedx(report), source, public)
        (OUT / (ident + '.md')).write_text('> ' + PUBLIC_NOTICE + '\n\n' + md)
        sbom = json.loads(sbom)
        sbom.setdefault('metadata', {}).setdefault('properties', []).append({'name': 'defile:demonstration', 'value': PUBLIC_NOTICE})
        (OUT / (ident + '.sbom.json')).write_text(json.dumps(sbom, indent=2) + '\n')
        item = dict(id=ident, label=sample['label'], binaries=len(raw['binaries']), findings=len(raw['findings']),
                    functions=sum(len(b['functions']) for b in raw['binaries']), files=raw['file_count'],
                    input_hashes=inputs, report_sha256=hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest(),
                    builds=builds, architecture=sample['architecture'], family=sample['family'])
        manifest['samples'].append(item)
        print(json.dumps({k: v for k, v in item.items() if k not in ('input_hashes', 'builds', 'report_sha256')}), flush=True)
    data['jobs'] = jobs + data['jobs']
    for job in data['jobs']:
        if job['id'] not in generated_ids:
            job['sample'] = dict(family='Foundations', architecture='x86_64',
                                 revision='Recorded workflow' if job.get('kind') == 'extract' or job.get('recorded_timeline') else 'Foundation',
                                 purpose='Original educational fixture and recorded workflow, retained for reproducibility.',
                                 topics=['Foundation', 'Engine recording'], related_cves=[], investigation=[])
    data['default_sample'] = specifications['default_sample']
    data['default_compare'] = specifications['default_compare']
    data['library'] = {'reviewed_at': references['reviewed_at'], 'notice': PUBLIC_NOTICE,
                       'scenario_count': len(specifications['samples']), 'families': sorted({s['family'] for s in specifications['samples']}),
                       'architectures': sorted({s['architecture'] for s in specifications['samples']})}
    data['vulndb']['curated'] = references['curated']
    data['engine_version'] = __version__
    data['vulndb']['cve_bin_tool']['available'] = False
    data['vulndb']['cve_bin_tool']['recorded_catalogue'] = True
    data['vulndb']['source_references'] = references['sources']
    data['vulndb']['reviewed_at'] = references['reviewed_at']
    data['vulndb']['notice'] = references['notice']
    manifest['library_recorded_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    manifest['library_spec_sha256'] = hashlib.sha256(SPEC.read_bytes()).hexdigest()
    manifest['cve_snapshot_sha256'] = hashlib.sha256((ROOT / 'demo/curated-cves.json').read_bytes()).hexdigest()
    (OUT / 'data.json').write_text(json.dumps(data, indent=2) + '\n')
    (OUT / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({'reports': len(data['reports']), 'jobs': len(data['jobs']), 'new_scenarios': len(jobs)}))

if __name__ == '__main__':
    main()
