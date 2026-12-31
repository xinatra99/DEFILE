"""Credibility regressions: avoid unjustified findings and invalid exports."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from defile.loader import load_elf
from defile.model import AnalysisReport, BinaryInfo, ComponentInfo, Evidence, Finding, Function, Severity
from defile.re.disasm import DisasmResult
from defile.vuln.crossbinary import detect_cross_binary_taint
from defile.vuln.backdoor import scan_backdoors
from defile.inventory.service_id import detect_services
from defile.report.sbom import render_cyclonedx
from defile.re.mitigations import detect_mitigations, _nx
from defile.vuln.cve import _vulnerable

def test_inclusive_advisory_bound_does_not_invent_a_fixed_version_and_reference_only_cannot_match():
    entry={'version_ge':'1.31.0','version_le':'1.38.0'}
    assert _vulnerable('1.31.0',entry)
    assert _vulnerable('1.38.0',entry)
    assert not _vulnerable('1.38.1',entry)
    assert not _vulnerable('1.30.1',entry)
    assert not _vulnerable('1.38.0',dict(entry,reference_only=True))

def unit(path, *, imports=(), exports=(), library=False, arch='x86_64', functions=()):
    info=BinaryInfo(path=path,sha256='fixture',arch=arch,bits=64,endian='little',
                    imports=list(imports),exports=list(exports),is_library=library)
    return info,DisasmResult(functions=list(functions))

def test_local_names_in_unrelated_binaries_do_not_create_cross_binary_paths():
    functions=[Function('request',0x100,calls=['getenv','copy_profile']),
               Function('copy_profile',0x200,calls=['strcpy'])]
    units=[unit('/bin/a',imports=['getenv','strcpy'],exports=['copy_profile'],functions=functions),
           unit('/bin/b',imports=['getenv','strcpy'],exports=['copy_profile'],functions=functions)]
    assert detect_cross_binary_taint(units)==[]

def test_cross_binary_candidates_require_imports_compatible_libraries_and_unique_provider_ids():
    caller=unit('/www/request',imports=['getenv','dispatch'],functions=[Function('request',0x100,calls=['getenv','dispatch'])])
    providers=[unit('/lib/libone.so',library=True,exports=['dispatch'],functions=[Function('dispatch',0x200,calls=['strcpy'])]),
               unit('/lib/libtwo.so',library=True,exports=['dispatch'],functions=[Function('dispatch',0x300,calls=['strcpy'])]),
               unit('/lib/arm.so',library=True,arch='aarch64',exports=['dispatch'],functions=[Function('dispatch',0x400,calls=['strcpy'])]),
               unit('/bin/unrelated',exports=['dispatch'],functions=[Function('dispatch',0x500,calls=['strcpy'])])]
    results=detect_cross_binary_taint([caller,*providers])
    assert len(results)==2
    assert len({finding.id for finding in results})==2
    assert all('Actual loader resolution' in finding.description for finding in results)
    caller[0].imports=['getenv']
    assert detect_cross_binary_taint([caller,*providers])==[]

def test_configuration_names_and_normal_separate_ssh_daemons_are_not_command_replacements(tmp_path):
    for folder in ['bin','usr/sbin','etc/config']:(tmp_path/folder).mkdir(parents=True,exist_ok=True)
    (tmp_path/'bin/busybox').write_bytes(b'\x7fELF'+b'\0'*12)
    (tmp_path/'etc/passwd').write_text('root:x:0:0:fixture:/root:/bin/sh\n')
    (tmp_path/'etc/config/dropbear').write_text("config dropbear\n option Port '2222'\n")
    (tmp_path/'usr/sbin/dropbear').write_bytes(b'\x7fELF'+b'\0'*12)
    (tmp_path/'usr/sbin/sshd').write_bytes(b'\x7fELF'+b'\0'*12)
    (tmp_path/'bin/login').write_text('non-executable configuration placeholder')
    assert scan_backdoors(str(tmp_path))==[]
    (tmp_path/'bin/login').write_bytes(b'\x7fELF'+b'\0'*12)
    result=scan_backdoors(str(tmp_path))
    assert len(result)==1
    assert result[0].vuln_class=='command_provider_review'
    assert result[0].severity==Severity.LOW
    assert 'alone is not evidence of a backdoor' in result[0].description

def test_native_service_port_overrides_default_inferred_ports(tmp_path):
    (tmp_path/'usr/sbin').mkdir(parents=True)
    (tmp_path/'etc/config').mkdir(parents=True)
    (tmp_path/'etc/ssh').mkdir(parents=True)
    (tmp_path/'usr/sbin/lighttpd').write_bytes(b'\x7fELF\0lighttpd/1.4.76\0')
    (tmp_path/'usr/sbin/sshd').write_bytes(b'\x7fELF\0OpenSSH_9.9p2\0')
    (tmp_path/'etc/config/lighttpd.conf').write_text('server.port = 8080\n')
    (tmp_path/'etc/ssh/sshd_config').write_text('Port 2222\n')
    services={service.name:service for service in detect_services(str(tmp_path))}
    assert services['lighttpd'].ports==[8080]
    assert services['OpenSSH'].ports==[2222]
    assert all(service.port_source=='config' for service in services.values())

def test_stripped_pie_is_not_a_library_and_shared_object_main_does_not_make_it_pie(tmp_path):
    gcc=shutil.which('gcc')
    if not gcc:pytest.skip('gcc unavailable')
    source=tmp_path/'sample.c';source.write_text('int main(void){return 0;}')
    pie=tmp_path/'pie';shared=tmp_path/'libsample.so'
    subprocess.run([gcc,'-fPIE','-pie','-s',str(source),'-o',str(pie)],check=True)
    subprocess.run([gcc,'-shared','-fPIC',str(source),'-o',str(shared)],check=True)
    assert load_elf(str(pie)).is_library is False
    assert load_elf(str(shared)).is_library is True
    assert detect_mitigations(str(pie)).pie is True
    assert detect_mitigations(str(shared)).pie is False

def test_missing_stack_header_is_unknown_instead_of_an_asserted_disabled_protection():
    class NoStackMetadata:
        def iter_segments(self):return iter([])
    assert _nx(NoStackMetadata()) is None

def test_sbom_vulnerability_ids_and_component_references_are_unique_and_resolved():
    component=ComponentInfo(name='linux_kernel',version='6.1.0',cve_ids=['CVE-2099-0001'])
    report=AnalysisReport(target='educational-rootfs',tool_version='test',components=[component])
    for index in range(2):
        report.findings.append(Finding(id=str(index),title='Candidate',vuln_class='known_cve',
            severity=Severity.HIGH,confidence=.6,component='linux_kernel@6.1.0',rule='known-cve',
            cve_ids=['CVE-2099-0001'],evidence=[Evidence(binary='')]))
    document=json.loads(render_cyclonedx(report))
    assert len(document['vulnerabilities'])==1
    refs=[c['bom-ref'] for c in document['components']]+[v['bom-ref'] for v in document['vulnerabilities']]
    assert len(refs)==len(set(refs))
    assert document['vulnerabilities'][0]['affects']==[{'ref':'linux_kernel@6.1.0'}]
    assert document['vulnerabilities'][0]['analysis']['state']=='in_triage'
