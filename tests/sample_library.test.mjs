import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';

const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url),'utf8');
const data=JSON.parse(read('demo/data/data.json'));
const spec=JSON.parse(read('demo/fixtures/library.json'));
const manifest=JSON.parse(read('demo/data/manifest.json'));
const references=JSON.parse(read('demo/curated-cves.json'));
const context=vm.createContext({Response,URL,structuredClone});
vm.runInContext(read('demo/data-adapter.js'),context);
const api=context.DefileDemo.createAdapter(data);
function app(){const context=vm.createContext({localStorage:{getItem:()=>null},DEFILE_TRANSPORT:{}});vm.runInContext(read('service/web/workbench.js'),context);const instance=vm.runInContext('app()',context);instance.jobs=structuredClone(data.jobs);return instance;}

test('library contains distinct recorded scenarios across real ELF architecture variants',()=>{
  assert.equal(spec.samples.length,12);assert.equal(Object.keys(data.reports).length,15);
  assert.equal(data.default_sample,'sample-forge-baseline');
  assert.deepEqual(new Set(spec.samples.flatMap(s=>s.binaries.map(b=>b.arch))),new Set(['x86_64','ARMv7','Thumb-2','AArch64','MIPS32 LE','MIPS32 BE']));
  const mapped={x86_64:'x86_64',ARMv7:'arm','Thumb-2':'arm',AArch64:'aarch64','MIPS32 LE':'mips','MIPS32 BE':'mips'};
  const hashes=new Set();
  for(const sample of spec.samples){
    const r=data.reports[sample.id].report,entry=manifest.samples.find(s=>s.id===sample.id);
    assert.ok(r.demo_provenance.recorded);assert.equal(r.demo_provenance.binaries_executed,false);
    assert.equal(entry.builds.length,sample.binaries.length);assert.ok(entry.builds.every(b=>b.compiler&&b.executed===false));
    assert.equal(r.binaries.length,sample.binaries.length);
    for(const binary of sample.binaries){const info=r.binaries.find(b=>b.path.endsWith('/'+binary.path));assert.ok(info,binary.path);assert.match(info.arch,new RegExp(mapped[binary.arch],'i'));hashes.add(info.sha256);}
  }
  assert.ok(hashes.size>20,'Library is not just duplicate executable copies');
});

test('recordings expose actual services, applet evidence, script classes and call-graph candidates',()=>{
  const r=data.reports['sample-forge-baseline'].report;
  assert.ok(r.services.some(s=>s.name==='lighttpd'));assert.ok(r.services.some(s=>s.name.includes('Dropbear')));
  assert.ok(r.busybox_audit.compiled_in.includes('httpd'));assert.ok(r.busybox_audit.init_scripts.length>0);
  for(const kind of ['command_injection','buffer_overflow','format_string','weak_permissions','known_cve'])assert.ok(r.findings.some(f=>f.vuln_class===kind),kind);
  assert.ok(r.findings.some(f=>f.evidence.some(e=>e.taint_path?.length>2)));
  assert.ok(data.reports['sample-atlas-fleet'].report.arch_summary.includes('mips'));
});

test('paired samples compare independently recorded findings and files with a smaller hardened result',()=>{
  for(const baseline of spec.samples.filter(s=>s.revision==='Baseline'&&s.compare_with)){
    const hardened=spec.samples.find(s=>s.id===baseline.compare_with);
    const a=data.reports[baseline.id].report,b=data.reports[hardened.id].report;
    assert.ok(b.findings.length<a.findings.length,baseline.id);
    assert.ok(!b.findings.some(f=>f.vuln_class==='hardcoded_credential'),'Hardened fixture contains no password-value placeholder');
    const difference=api.compare(baseline.id,hardened.id,[]);
    assert.ok(difference.removedTotal>0);assert.ok(difference.fileDiff.modified.length>0);
    assert.notEqual(manifest.samples.find(s=>s.id===baseline.id).report_sha256,manifest.samples.find(s=>s.id===hardened.id).report_sha256);
  }
});

test('family, architecture, revision and CVE searches compose and reset without changing Full data',()=>{
  const instance=app();instance.sampleFamily='Industrial gateway';assert.equal(instance.visibleJobs.length,2);
  instance.sampleRevision='Hardened';assert.equal(instance.visibleJobs.length,1);
  instance.clearSampleFilters();instance.sampleArchitecture='MIPS32 BE';assert.equal(instance.visibleJobs.length,2,'Includes the mixed fleet');
  instance.clearSampleFilters();instance.scanSearch='CVE-2026-157324';assert.ok(instance.visibleJobs.length>=7);
  instance.clearSampleFilters();assert.equal(instance.visibleJobs.length,data.jobs.length);
  instance.isDemo=false;instance.sampleFamily='missing';instance.sampleArchitecture='missing';assert.equal(instance.visibleJobs.length,data.jobs.length);
});

test('reference-only advisories never become generated findings and reviewed snapshots agree',()=>{
  const snapshot=crypto.createHash('sha256').update(read('demo/curated-cves.json')).digest('hex');
  const all=Object.values(references.curated).flat();
  assert.equal(new Set(all.map(x=>x.cve)).size,18);
  assert.ok(all.some(x=>x.source_updated_at?.startsWith('2026-12')));
  const referenceOnly=new Set(all.filter(x=>x.reference_only).map(x=>x.cve));
  for(const sample of spec.samples){const r=data.reports[sample.id].report;assert.equal(r.demo_provenance.cve_snapshot_sha256,snapshot);for(const f of r.findings)for(const cve of f.cve_ids)assert.ok(!referenceOnly.has(cve),cve);}
  const curl=all.find(x=>x.cve==='CVE-2025-0725');assert.equal(curl.severity,'low');assert.match(curl.affected_text,/zlib/);
  const packaging=all.find(x=>x.cve==='CVE-2026-140044');assert.equal(packaging.reference_only,true);assert.deepEqual(packaging.versions,['1.38.0-r8']);
});

test('CVE reference search preserves affected-version explanations and applicability metadata',()=>{
  const instance=app();instance.vulnDB=data.vulndb;instance.vulnDBCveFilter='CVE-2026-140044';
  assert.equal(instance.vulnDBRows.length,1);assert.equal(instance.vulnDBRows[0].referenceOnly,true);assert.match(instance.vulnDBRows[0].versionText,/1.38.0-r8/);assert.match(instance.vulnDBRows[0].applicability,/Packaging-specific/);
  instance.vulnDBCveFilter='zlib';assert.equal(instance.vulnDBRows.length,1);
});

test('new sample illustrations describe the selected evidence without claiming Ghidra or AI execution',async()=>{
  const id='sample-forge-baseline';
  const findings=await(await api.request('/api/jobs/'+id+'/findings?q=strcpy&all=1')).json();
  const preview=findings.items.find(f=>f.demo_pseudocode);assert.ok(preview);assert.match(preview.pseudocode,/void copy_profile/);assert.match(preview.pseudocode,/Not generated by Ghidra/);
  const ai=await(await api.request('/api/jobs/'+id+'/ai-analysis')).json();assert.match(ai.content,/Forge industrial gateway/);assert.match(ai.content,/AArch64/);assert.match(ai.content,/not generated by an AI provider/);assert.match(ai.content,/Reference/);
});

test('every new JSON, Markdown and SBOM download corresponds to its recorded report',()=>{
  for(const sample of spec.samples){
    const exported=JSON.parse(read('demo/data/'+sample.id+'.json'));
    assert.deepEqual(exported,data.reports[sample.id].report);
    assert.equal(new Set(exported.findings.map(f=>f.id)).size,exported.findings.length,'Distinct public finding IDs');
    const md=read('demo/data/'+sample.id+'.md');for(const f of exported.findings)assert.ok(md.includes(f.id),sample.id+': '+f.id);
    const sbom=JSON.parse(read('demo/data/'+sample.id+'.sbom.json'));assert.equal(sbom.bomFormat,'CycloneDX');assert.ok(sbom.metadata.properties.some(p=>p.name==='defile:demonstration'));
  }
});
