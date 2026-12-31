import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const out=path.join(root,'dist/live');
for(const file of ['demo/live.js','demo/data-adapter.js','service/web/workbench.js','service/web/interface.js'])execFileSync(process.execPath,['--check',path.join(root,file)]);
fs.mkdirSync(out,{recursive:true});
const copy=(from,to)=>fs.cpSync(path.join(root,from),path.join(out,to),{recursive:true});
for(const name of ['workbench.js','interface.js','workbench.css','evidence.css','fonts','vendor'])copy('service/web/'+name,name);
for(const name of ['data-adapter.js','live.js','live.css','favicon.svg','data'])copy('demo/'+name,'demo/'+name);
copy('demo/favicon.svg','favicon.svg');
const recordedData=JSON.parse(fs.readFileSync(path.join(out,'demo/data/data.json'),'utf8'));
const references=JSON.parse(fs.readFileSync(path.join(root,'demo/curated-cves.json'),'utf8'));
recordedData.vulndb.curated=references.curated;recordedData.vulndb.source_references=references.sources;
recordedData.vulndb.reviewed_at=references.reviewed_at;recordedData.vulndb.notice=references.notice;
fs.writeFileSync(path.join(out,'demo/data/data.json'),JSON.stringify(recordedData,null,2)+'\n');
copy('demo/curated-cves.json','demo/curated-cves.json');
copy('demo/cve-review.json','demo/cve-review.json');
for(const name of ['LICENSE','NOTICE'])copy(name,name);
copy('demo/fixtures','samples/fixtures');
copy('demo/README.md','samples/PROVENANCE.md');
let html=fs.readFileSync(path.join(root,'service/web/index.html'),'utf8');
html=html.replace('<script src="compat-storage.js"></script>','');
html=html.replace('localStorage.getItem("defile-theme")','sessionStorage.getItem("defile-live:defile-theme")');
html=html.replace(/<title>[^<]*<\/title>/,'<title>DEFILE | Demo</title>');
html=html.replace('href="favicon.svg"','href="/demo/favicon.svg"');
html=html.replace('<meta charset="utf-8">','<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'unsafe-inline\' \'unsafe-eval\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' blob: data:; connect-src \'self\'; font-src \'self\'; base-uri \'none\'; form-action \'none\'">');
html=html.replace('<h1>DEFILE</h1>','<h1>DEFILE Live</h1>');
html=html.replace('<link rel="stylesheet" href="/evidence.css">','<link rel="stylesheet" href="/evidence.css">\n<link rel="stylesheet" href="/demo/live.css">');
html=html.replace('<script src="/workbench.js"></script>','<script src="/demo/data-adapter.js"></script>\n<script src="/demo/live.js"></script>\n<script src="/workbench.js"></script>');
// Edition copy/presentation only. The actual Full source has no demo conditions.
html=html.replaceAll('x-text="targetName(j.target)"','x-text="j.label || targetName(j.target)"');
html=html.replaceAll('x-text="targetName(selJob.target)"','x-text="selJob.label || targetName(selJob.target)"');
html=html.replace('x-text="statusLabel(j.status)"','x-text="j.recorded_timeline ? \'Recorded\' : statusLabel(j.status)"');
html=html.replace('x-text="statusLabel(selJob.status)"','x-text="selJob.recorded_timeline ? \'Recorded\' : statusLabel(selJob.status)"');
html=html.replace("selJob.status!=='completed'","(selJob.status!=='completed' || selJob.recorded_timeline)");
html=html.replaceAll("selJob.status==='completed' &&", "selJob.status==='completed' && !selJob.recorded_timeline &&");
html=html.replaceAll("'Decompiled pseudocode (Ghidra)'","'Illustrative pseudocode (Ghidra preview)'");
html=html.replace("'Ghidra is not installed on this server.'","'Live decompilation is unavailable in this public demo.'");
html=html.replace("vulnDBCoverage?.available ? 'cve-bin-tool: available' : 'cve-bin-tool: unavailable (missing or disabled)'","'Recorded checker catalogue · no live scanner'");
html=html.replace("'CVE entries in the local synced database'","'Live synchronization unavailable in demo'");
html=html.replace('class="chip" :class="vulnDBCoverage?.available ? \'ok\' : \'bad\'"','class="chip neutral"');
html=html.replace("vulnDBCoverage?.available && vulnDBCoverage.checkers?.length","vulnDBCoverage?.checkers?.length");
html=html.replace("'Show covered component checkers'","'Show recorded checker names (not advisory coverage)'");
html=html.replaceAll("'components covered'","'recorded checker names'");
html=html.replace("<th x-text=\"'Severity'\"></th><th x-text=\"'Affected versions'\"></th>","<th>Review priority</th><th x-text=\"'Affected versions'\"></th>");
html=html.replace("'Too many to list individually (often 10,000s–100,000s per source) — matched against your scan\\u0027s actual components instead of browsed here.'","'The checker catalogue is recorded. No live synchronization or comprehensive component matching occurs in this static edition.'");
html=html.replace("'AI-assisted triage over this job\\u0027s findings — pick a configured provider and run an on-demand analysis. The AI only ever reads findings already computed by the scan; it does not re-scan the firmware.'","'Explore an illustrative investigation response written for this sample. Supporting findings are real engine output; no provider is configured or contacted.'");
html=html.replace("'Extracted regions'","'Recorded extracted regions'");
html=html.replace("'Moria ready'","'Recorded samples'");
html=html.replace('id="analysis-target" type="text"','id="analysis-target" type="text" readonly');
for(const [format,extension] of [['json','json'],['md','md'],['sbom','sbom.json']])html=html.replace(`<a :href="exportURL('${format}')">`,`<a :href="exportURL('${format}')" :download="'defile-demo-'+selectedId+'.${extension}'">`);
// Live-only page frame. Keep the shared application components and bindings intact.
function frame(marker, replacement) {
  if (html.split(marker).length !== 2) throw new Error('Unexpected Live shell markup: '+marker);
  html=html.replace(marker,()=>replacement);
}
frame('<header aria-label="Application">','<div class="live-frame"><header aria-label="Application">');
frame('</main>','</main></div>');
frame('<nav class="segnav" aria-label="Workspace tools">','<nav class="segnav" aria-label="Workspace tools"><span class="rail-caption">Workspace</span>');
frame('<div class="scanctx" x-show="selJob">','<div class="scanctx" x-show="selJob"><span class="live-path">Workspace <span aria-hidden="true">/</span></span>');
frame('<div class="sample-intro" x-show="isDemo"><h2>Explore DEFILE</h2>', '<details class="sample-intro" x-show="isDemo"><summary>Explore DEFILE</summary>');
frame('no live execution</span></div>', 'no live execution</span></details>');
html=html.replace('Choose a recorded sample below. Start with the original, review its findings, then compare the hardened version.',
  'Explore routers, cameras, industrial gateways and edge appliances. Filter by architecture or scenario, inspect recorded evidence, then compare a baseline with its hardened fixture.');
frame('<div class="raillist">', `<div class="sample-filters" aria-label="Sample library filters">
  <label><span>Device family</span><select x-model="sampleFamily" aria-label="Filter sample family"><option value="">All families</option><template x-for="family in sampleFamilies" :key="family"><option :value="family" x-text="family"></option></template></select></label>
  <div class="sample-filter-row"><label><span>Architecture</span><select x-model="sampleArchitecture" aria-label="Filter sample architecture"><option value="">All architectures</option><template x-for="arch in sampleArchitectures" :key="arch"><option :value="arch" x-text="arch"></option></template></select></label>
  <label><span>Revision</span><select x-model="sampleRevision" aria-label="Filter sample revision"><option value="">All revisions</option><option value="Baseline">Baseline</option><option value="Hardened">Hardened</option><option value="Foundation">Foundation</option><option value="Recorded workflow">Recorded workflow</option></select></label></div>
  <div class="sample-filter-count"><span x-text="visibleJobs.length+' of '+jobs.length+' samples'"></span><button class="ghost sm" x-show="scanSearch || sampleFamily || sampleArchitecture || sampleRevision" @click="clearSampleFilters()">Reset filters</button></div>
</div><div class="raillist">`);
html=html.replace('@click="scanSearch=\'\'">Clear search</button>','@click="clearSampleFilters()">Reset filters</button>');
frame('    <!-- CVE DATABASE -->', `<template x-if="selectedSample && !showVulnDB && !showSensitiveDict && !compareMode"><section class="sample-context" aria-label="Sample investigation guide">
  <div class="sample-context-top"><span class="sample-context-kicker" x-text="[selectedSample.family,selectedSample.architecture].filter(Boolean).join(' · ')"></span><button class="ghost sm" x-show="selectedSample.compare_with" @click="compareSamplePair()">Compare baseline & hardened</button></div>
  <p x-text="selectedSample.purpose"></p>
  <div class="sample-topic-list"><template x-for="topic in (selectedSample.topics || [])" :key="topic"><span class="chip neutral" x-text="topic"></span></template></div>
  <details x-show="selectedSample.investigation?.length"><summary>Investigation guide & advisory context</summary><ol><template x-for="step in (selectedSample.investigation || [])" :key="step"><li x-text="step"></li></template></ol><div class="sample-related-cves"><template x-for="cve in (selectedSample.related_cves || [])" :key="cve"><a :href="cveUrl(cve)" target="_blank" rel="noopener"><span x-text="cve"></span><small x-text="selectedSample.matched_cves?.includes(cve) ? 'Banner-match candidate' : 'Reference context only'"></small></a></template></div></details>
</section></template>
    <!-- CVE DATABASE -->`);
html=html.replace("<h3 x-text=\"'Curated fallback database'\"></h3>",`<h3>Reviewed CVE reference library</h3><p class="context-copy" x-text="'Reviewed '+(vulnDB?.reviewed_at || 'snapshot')+' · '+Object.keys(vulnDB?.curated || {}).length+' components. Reference-only entries are excluded from engine correlation; banner matches still require build and configuration validation.'"></p><label class="cve-library-search"><span>Search references</span><input type="search" x-model="vulnDBCveFilter" aria-label="Search CVE references" placeholder="CVE, component, affected version or prerequisite"></label>`);
frame('<td x-text="row.summary"></td>', `<td><p class="cve-reference-summary" x-text="row.summary"></p><span class="demo-label" x-text="row.referenceOnly ? 'Reference only' : 'Banner-match candidate'"></span><p class="cve-applicability" x-show="row.applicability" x-text="row.applicability"></p><small class="muted" x-show="row.sourceUpdatedAt" x-text="'Source updated '+row.sourceUpdatedAt.slice(0,10)"></small></td>`);
fs.writeFileSync(path.join(out,'index.html'),html);
fs.writeFileSync(path.join(out,'robots.txt'),'User-agent: *\nDisallow: /\n');
fs.writeFileSync(path.join(out,'404.html'),html);
const deny=[/C:[\\/]Users[\\/]/i,/\/mnt\/c\/Users\//i,/\/home\/[^/]+\//i,/BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/,/Defile-[A-Za-z0-9_-]{16}/,/acceptance-fixture-only/];
function check(dir){for(const e of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,e.name);if(e.isDirectory()){if(['.tools','.validation','.venv','.git'].includes(e.name))throw Error('Forbidden directory '+p);check(p);}else {if(/(?:users\.json|ai\.key|reports\.db|\.elf|\.exe|\.bin)$/.test(e.name))throw Error('Forbidden runtime/binary '+p);if(/\.(?:html|js|css|json|md|txt)$/.test(e.name)){const content=fs.readFileSync(p,'utf8');for(const pattern of deny)if(pattern.test(content))throw Error('Private content in '+p+' matching '+pattern);}}}}
check(out);
console.log('DEFILE Live built and privacy-checked: dist/live');
