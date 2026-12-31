import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../demo/data-adapter.js',import.meta.url),'utf8');
const data=JSON.parse(fs.readFileSync(new URL('../demo/data/data.json',import.meta.url)));
function adapter(input){const context=vm.createContext({Response,URL,structuredClone});vm.runInContext(source,context);return context.DefileDemo.createAdapter(input);}

test('function comparison notices changed bodies even when sizes and imported calls are unchanged',()=>{
  const copy=structuredClone(data),id='sample-original';
  copy.reports.a=structuredClone(copy.reports[id]);copy.reports.b=structuredClone(copy.reports[id]);
  const fn=copy.reports.b.report.binaries[0].functions[0];
  fn.fingerprint='different-instruction-body';
  const result=adapter(copy).compare('a','b',[]);
  assert.equal(result.functionDiff.counts.modified,1);
  assert.equal(result.functionDiff.counts.unchanged,copy.reports.a.report.binaries[0].functions.length-1);
});

test('comparison cannot label missing function-body fingerprints as verified unchanged',()=>{
  const copy=structuredClone(data),id='sample-original';
  copy.reports.a=structuredClone(copy.reports[id]);copy.reports.b=structuredClone(copy.reports[id]);
  copy.reports.a.report.binaries[0].functions[0].fingerprint='';
  const result=adapter(copy).compare('a','b',[]);
  assert.equal(result.functionDiff.counts.modified,1);
});

test('all recorded vulnerability SBOM references are unique and refer to inventory components',()=>{
  for(const entry of Object.values(data.reports)){
    const id=Object.keys(data.reports).find(id=>data.reports[id]===entry);
    const sbom=JSON.parse(fs.readFileSync(new URL('../demo/data/'+id+'.sbom.json',import.meta.url)));
    const refs=[...sbom.components,...sbom.vulnerabilities].map(item=>item['bom-ref']).filter(Boolean);
    assert.equal(new Set(refs).size,refs.length,id);
    const components=new Set(sbom.components.map(item=>item['bom-ref']));
    for(const vulnerability of sbom.vulnerabilities)for(const affected of vulnerability.affects||[])assert.ok(components.has(affected.ref),id+': '+affected.ref);
  }
});
