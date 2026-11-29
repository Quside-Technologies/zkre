import fs from 'node:fs/promises';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
const require=createRequire(process.env.ARTIFACT_TOOL_NODE_MODULES ? path.join(process.env.ARTIFACT_TOOL_NODE_MODULES,'runtime.cjs') : import.meta.url);
const {Presentation,PresentationFile}=await import(pathToFileURL(require.resolve('@oai/artifact-tool')).href);
const out=process.argv[2]||path.dirname(new URL(import.meta.url).pathname);await fs.mkdir(out,{recursive:true});
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={bg:'#F7F8FA',ink:'#162B3A',teal:'#007E87',pale:'#DFF2F0',blue:'#275EA5',light:'#E7EEF9',muted:'#5B6B79',line:'#A9BAC5',red:'#AF3E40',rose:'#F8E8E6',white:'#FFFFFF'};
function rect(s,x,y,w,h,fill=C.white,stroke='none'){return s.shapes.add({geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:{fill:stroke,width:stroke==='none'?0:1.5}});}
function t(s,str,x,y,w,h=45,size=24,color=C.ink,bold=false){let a=rect(s,x,y,w,h,'none');a.text=str;a.text.style={typeface:'Arial',fontSize:size,color,bold,autoFit:'none'};return a;}
function box(s,title,sub,x,y,w=240,h=110,color=C.teal){let a=rect(s,x,y,w,h,C.white,color);rect(s,x,y,6,h,color);t(s,title,x+20,y+17,w-34,40,22,color,true);if(sub)t(s,sub,x+20,y+59,w-34,h-60,18,C.muted);return a;}
function link(s,a,b,from='right',to='left',color=C.teal){let c=s.shapes.connect(a,b,{kind:'straight',fromSide:from,toSide:to,line:{fill:color,width:2.5,style:'solid'},tail:{type:'triangle',width:'med',length:'med'}});c.bringToFront();return c;}
function base(k,title,sub){let s=p.slides.add();s.background.fill=C.bg;t(s,'ZKee — Entropy Evidence',56,25,1000,30,18,C.teal,true);t(s,title,56,78,1170,70,38,C.ink,true);t(s,sub,56,151,1170,55,21,C.muted);rect(s,56,665,1168,1,C.line);t(s,'RISC-V · Salus / TSM and verifier path',56,679,1080,26,15,C.muted);t(s,String(p.slides.items.length).padStart(2,'0'),1170,675,55,30,19,C.teal,true);return s;}
function note(s,str){s.speakerNotes.textFrame.setText(str);}
// Problem and concept, adapted from the original ZKae.pdf, pages 2-4.
{
let s=base(0,'Why entropy evidence matters','Secure applications receive random bytes with little context about the source during use.');
let a=box(s,'Application','Key generation or confidential workload',56,250,350,120);
let b=box(s,'Randomness API','Library, driver or hardware interface',466,250,350,120);
let c=box(s,'Random bytes','Input to a cryptographic operation',876,250,348,120);
link(s,a,b);link(s,b,c);
t(s,'What the bytes alone do not tell the verifier',56,421,1168,42,28,C.teal,true);
t(s,'Which source supplied them?\nWhat did it report during use?',56,480,530,92,26);
t(s,'Is the report fresh?\nDoes it belong to this operation?',666,480,550,92,26);
t(s,'Static validation provides context. Runtime evidence describes the particular use.',56,607,1168,42,23,C.muted);
note(s,'Adapted from the user-supplied original ZKae.pdf, page 2: The need for entropy evidence. Ordinary randomness APIs generally return bytes without the proposed per-operation source evidence. This does not assert that all existing interfaces lack status or health tests. Static validation and authenticated runtime source reports have complementary roles; neither proves unpredictability.');
}
{
let s=base(0,'Platform and on-chip entropy evidence','Conventional TRNGs and quantum entropy sources can use the same evidence semantics.');
let a=box(s,'External device','Platform entropy source',56,230,290,106);
let b=box(s,'SPDM','Authenticated evidence retrieval',402,230,310,106);
let c=box(s,'On-chip source','Entropy within a processor',56,394,290,106);
let d=box(s,'ZKee + collector','Capture, bind and sign reports',402,394,310,106);
let e=box(s,'Verifier appraisal','Evidence + trusted references + policy',840,310,384,134,C.blue);
link(s,a,b);link(s,c,d);link(s,b,e);link(s,d,e);
t(s,'DICE can provide platform identity. CoVE / Salus supplies the trusted workload context.',56,540,1168,58,24,C.ink,true);
t(s,'RATS defines the appraisal roles. External entropy mappings still need a profile.',56,612,1168,37,22,C.muted);
note(s,'Original ZKae.pdf pages 3-4 motivate reuse of DICE and confidential-computing frameworks. Extended with the agreed complementary external-device SPDM and integrated-source ZKee architecture. DICE is an identity/key hierarchy, not by itself a runtime collection API. SPDM does not by itself standardize entropy claims or sample binding. This repository demonstrates ZKee/Salus, not a production SPDM entropy implementation. References: README.md; docs/integration_specification.md; https://www.rfc-editor.org/rfc/rfc9334.html ; https://trustedcomputinggroup.org/resource/dice-concise-evidence-binding-for-spdm/');
}
{
let s=base(0,'An example of entropy evidence','Illustrative source reports for a key-generation request, with policy applied by a verifier.');
t(s,'STATIC SOURCE CLAIM',56,230,540,34,19,C.teal,true);
t(s,'Profile identifies source and estimator\nStatic h-min: about 0.95 bits per bit\nLive-estimator capability: present',56,278,580,136,25);
t(s,'REPORT FOR THIS OPERATION',684,230,540,34,19,C.blue,true);
t(s,'Live h-min: about 0.92 bits per bit\nHealth: no reported interval failure\nChallenge, operation and sample binding',684,278,540,136,25);
rect(s,56,448,1168,2,C.line);
let a=box(s,'Authenticated report','Signature, freshness and binding',56,486,350,104);
let b=box(s,'Verifier policy','Trusted profile and health rules',466,486,350,104);
let c=box(s,'Decision','Accept or reject the request',876,486,348,104,C.blue);link(s,a,b);link(s,b,c);
t(s,'No live estimator means unavailable, not a static figure copied into a live field.',56,613,1168,36,22,C.muted);
note(s,'Illustrative values from Jordi’s structure proposal and docs/references/legacy-entropy-evidence-structure-v6.pdf section 6: Q8.8 0x00F3 and 0x00EC approximate 0.95 and 0.92. These are not measurements or certification of the demo source. A signature authenticates the source report; it does not establish the physical estimate is true. Acceptance also depends on independent trusted information and explicit policy. No default entropy floor. Source context: original ZKae.pdf page 2.');
}
{
let s=base(0,'Why an architectural interface?','The design couples entropy delivery to protected evidence state.');
let a=box(s,'Deliver a sample','Update protected operation binding',56,259,350,125);
let b=box(s,'Capture the interval','Freeze one coherent evidence bank',466,259,350,125);
let c=box(s,'Collect for attestation','Respect domain ownership and lifecycle',876,259,348,125);link(s,a,b);link(s,b,c);
t(s,'The current proposal expresses this contract with four register-only operations.',56,434,1168,72,29,C.ink,true);
t(s,'A CSR or MMIO design could provide equivalent semantics. It would still need\nprotected updates, atomic capture, access control and defined virtualization behavior.',56,527,1168,81,24,C.muted);
t(s,'The existing Zkr seed CSR supplies entropy and status; ZKee adds the evidence contract.',56,617,1168,34,21,C.teal,true);
note(s,'Sources: README.md, security_architecture.md, privilege_domain.md, docs/integration_specification.md. The choice of instructions is a proposal, not a claim of necessity over CSR/MMIO or a benchmarked performance benefit. Zkr seed already supplies operational status: https://docs.riscv.org/reference/isa/unpriv/scalar-crypto.html . Hardware signing and CBOR serialization are outside the proposed instructions.');
}

// Concept
{
let s=base(0,'ZKee: evidence about the entropy you use','A proposed RISC-V interface for source identity, reported health and entropy-use binding.');
let src=box(s,'Entropy source','Produces samples and reports state',56,330,310,126);
let op=box(s,'ZKee instructions','Sample, inspect and capture',482,330,310,126);
let use=box(s,'Trusted consumer','Uses entropy for an operation',914,330,310,126);
link(s,src,op);link(s,op,use);
t(s,'rnd',501,270,83,45,27,C.teal,true);t(s,'est',584,270,83,45,27,C.teal,true);t(s,'info',667,270,83,45,27,C.teal,true);t(s,'ctrl',750,270,100,45,27,C.teal,true);
t(s,'Which source?  What state?  Which operation and delivered samples?',56,514,1168,57,28,C.ink,true);
t(s,'Platform attestation authenticates the report. The verifier decides whether to accept it.',56,592,1168,55,23,C.muted);
note(s,'Source: README.md; docs/integration_specification.md. Four proposed custom instructions retain zkae.* code aliases. The extension holds no signing key and performs no CBOR serialization. A binding accumulator covers nonce, operation identity and delivered entropy samples. The current implementation uses synthetic entropy. Evidence records authenticated source reports; it cannot prove physical entropy quality.');
}
// 1 — ecosystem and trust boundary
{
let s=base(1,'From entropy source to a remote decision','A trusted workload requests evidence. A remote verifier authenticates and appraises it.');
rect(s,56,231,840,325,C.pale);t(s,'RISC-V PLATFORM',78,245,780,30,17,C.teal,true);
let a=box(s,'Entropy source','Health + samples',80,330,225,120);
let b=box(s,'ZKee','Coherent evidence bank',350,330,235,120);
let c=box(s,'Salus / TSM','Collect + sign',630,330,240,120);
let d=box(s,'Remote verifier','Authenticate + appraise',946,330,277,120,C.blue);
link(s,a,b);link(s,b,c);link(s,c,d,'right','left',C.blue);
t(s,'source state',301,296,170,30,17,C.muted);t(s,'224 bytes',578,296,150,30,17,C.muted);t(s,'signed evidence',898,469,280,30,18,C.blue);
t(s,'Guest requests and forwards evidence',80,497,760,34,24,C.teal,true);
t(s,'ZKee records source evidence. The platform signs it. Verifier policy decides acceptance.',56,594,1168,48,25,C.ink,true);
note(s,'Sources: docs/integration_specification.md; docs/use_cases.md. This architecture reuses the existing Salus SBI evidence and certificate path. The guest requests and forwards the response; the horizontal edge abstracts that transport. Current demo uses QEMU-modeled entropy, disclosed test samples and a locally enrolled reference CDI key. It is a software diagnostic prototype, not production hardware or a full DICE chain validator.');
}
// Broader existing application use cases
{
let s=base(0,'Where entropy evidence can be used','Existing application use cases. The next slide narrows the focus to the two demonstrated evidence flows.');
t(s,'APPLICATION',56,218,410,32,18,C.teal,true);t(s,'DECISION OR ACTION',475,218,420,32,18,C.teal,true);t(s,'CURRENT COVERAGE',931,218,293,32,18,C.blue,true);
const rows=[
['Key generation + secret release','Release a secret to an accepted key','Host-model round trip'],
['Public-sample diagnostics','Recompute sample binding remotely','Host model + Salus'],
['Continuous health supervision','Respond to failures or missing reports','Host-model checkpoints'],
['DRBG seed provenance','Reject bad seeds or reseed crossings','Seed checks tested'],
['Platform admission','Admit or quarantine a platform','Admission service remains']
];
rows.forEach((r,i)=>{let y=266+i*70;let a=rect(s,56,y,379,56,C.pale);t(s,r[0],68,y+12,355,42,21,C.ink,true);let b=rect(s,475,y,416,56,C.white);t(s,r[1],487,y+12,392,42,20,C.ink);link(s,a,b);t(s,r[2],931,y+12,i<2?254:293,46,20,r[0]==='Platform admission'?C.muted:C.blue,true);});
for(let i=0;i<2;i++){ t(s,'▶',1190,278+i*70,34,35,23,C.teal,true); }
note(s,'Source: docs/integration_specification.md section 3.2, existing use cases. Key/secret release: Spike/host-model key binding, possession proof and encrypted round trip; production guest/broker and result transport remain. Supervision: sticky failure, recovery, skipped checkpoints and timeout in host model; real scheduler, durable logs, trend rules and enforcement remain. DRBG: bad-seed/healthy-capture and cross-reseed rejection tested; production secret-output DRBG integration remains. Platform admission: source checks exist in lab; actual admission/quarantine service remains. Public-sample diagnostics: existing host model and real Salus guest/SBI/certificate integration, with synthetic disclosed samples; disclosure is unsuitable for secret key material. Device-without-CoVE contracts are also documented in section 3.2 but are not an additional implemented demo.');
}
// Selected existing use cases
{
let s=base(0,'Two use cases for the demo','Demo 1: key generation and secret release. Demo 2: public-sample diagnostics in Salus.');
t(s,'DEMO 1: KEY GENERATION AND SECRET RELEASE',56,239,1110,36,21,C.teal,true);
let a=box(s,'Consumer keygen','Key-bound entropy evidence',56,292,330,112);
let b=box(s,'Verifier appraisal','Identity, binding and policy',448,292,330,112);
let c=box(s,'Encrypted secret','Release to the accepted key',840,292,384,112);link(s,a,b);link(s,b,c);
t(s,'DEMO 2: PUBLIC-SAMPLE DIAGNOSTICS IN SALUS',56,440,1110,36,21,C.blue,true);
let d=box(s,'Guest request','Challenge and VM subject',56,493,330,112,C.blue);
let e=box(s,'Salus collection','Signed bank and test samples',448,493,330,112,C.blue);
let f=box(s,'Host verifier','Signature, binding and health',840,493,384,112,C.blue);link(s,d,e,'right','left',C.blue);link(s,e,f,'right','left',C.blue);
note(s,'Sources: docs/use_cases.md and docs/integration_specification.md section 3.2. Demo 1 runs key generation, proof of possession and encrypted secret release in the Spike/host model. Demo 2 executes the real Salus guest/SBI/certificate diagnostic path with disclosed synthetic samples and independent host appraisal. Salus private guest key generation and secret-return transport remain unimplemented.');
}
// 2 — sequence
{
let s=base(2,'A workload request becomes signed evidence','The guest supplies a challenge. Salus controls collection and derives the subject identity.');
const xs=[76,381,686,991];const names=['TVM guest','Salus / TSM','ZKee bank','Host verifier'];
xs.forEach((x,i)=>{rect(s,x,226,215,54,i===3?C.blue:C.teal);t(s,names[i],x+12,237,197,35,23,C.white,true);rect(s,x+107,290,2,315,C.line);});
function msg(a,b,y,label,color=C.teal){let aa=rect(s,xs[a]+105,y,4,4,color),bb=rect(s,xs[b]+105,y,4,4,color);link(s,aa,bb,b>a?'right':'left',b>a?'left':'right',color);t(s,label,Math.min(xs[a],xs[b])+120,y-35,Math.abs(xs[b]-xs[a])-15,32,18,color,true);}
msg(0,1,331,'1  GetEvidence(challenge)');msg(1,2,410,'2  Collect → seal → capture');msg(2,1,474,'3  Coherent snapshot');msg(1,0,542,'4  Signed certificate');msg(0,3,611,'5  Forward to verifier',C.blue);
rect(s,400,344,280,32,C.pale);t(s,'Salus derives VM subject',410,348,265,29,17,C.teal);
note(s,'Sources: integration/legacy_salus_zkre/collector.rs, guest.rs, prepare.py, verify.py. Salus copies the 64-byte challenge once; guest cannot supply bank or subject. Collector BEGIN/ABSORB/SEAL uses eight disclosed diagnostic samples, CAPTURE reads all 224 bytes then RELEASE. Signed private ZKEESL02 payload (328 bytes) is carried in TCB-info vendorInfo through the existing Salus signer. Diagnostic slot zero is not a per-guest entropy service. Fixed regression challenge; host transport via diagnostic output.');
}
// 3 — bank schema
{
let s=base(3,'Static claims and live state','One coherent snapshot: 28 RV64 words · 224 bytes.');
rect(s,56,237,720,80,C.teal);t(s,'EST · 22 words',78,256,480,45,28,C.white,true);
rect(s,776,237,448,80,C.blue);t(s,'INFO · 6 words',798,256,398,45,28,C.white,true);
let a=box(s,'Live observations','Current · interval · seed',56,366,340,133);let b=box(s,'Always visible','Health · alarms · changes',436,366,340,133);let c=box(s,'INFO[5] declaration','Static h-min · caps · estimator ID',816,366,408,133,C.blue);

rect(s,56,539,720,82,C.pale);t(s,'Capability absent → corresponding live fields are zero',76,556,675,55,23,C.teal,true);
rect(s,816,539,408,82,C.light);t(s,'Fixed for a source boot\nLive fields follow capabilities',834,550,375,64,21,C.blue,true);
note(s,"Source: Jordi v5 proposal, docs/references/legacy-entropy-evidence-structure-v5.pdf; integration/bank.py; integration/patches/legacy-v5.patch. INFO[5] static_h_min Q8.8, capability bits EST and COND, profile-local estimator_id. Missing EST zeros live h-min/confidence; missing COND zeros conditioning fields in current, interval and seed copies. Empty-summary sentinels are preserved. Health, alarms and configuration changes are never gated. Static declaration is not a live measurement, capability is not current health; no ISA entropy floor.");
}
// 4 — verifier decision
{
let s=base(4,'Appraisal is a chain of explicit checks','A valid signature authenticates the report. It does not establish entropy quality by itself.');
const labels=[['Authenticate','Enrolled signing key'],['Bind request','Challenge + subject'],['Check evidence','Binding + structure'],['Apply policy','Health + seed history']];let arr=[];
labels.forEach((z,i)=>arr.push(box(s,z[0],z[1],56+i*296,291,260,120,i===3?C.blue:C.teal)));arr.slice(0,-1).forEach((a,i)=>link(s,a,arr[i+1]));

// Reference inputs for appraisal
rect(s,410,210,505,65,C.light);t(s,'Trusted profiles + relying-party policy',428,225,470,37,22,C.blue,true);
let reject=box(s,'REJECT','Any required check fails',353,508,318,103,C.red);let accept=box(s,'ACCEPT','All required checks pass',906,508,318,103,C.teal);
arr.slice(0,3).forEach(a=>link(s,a,reject,'bottom','top',C.red));link(s,arr[3],accept,'bottom','top');link(s,arr[3],reject,'bottom','right',C.red);
note(s,'Sources: integration/verifier.py, bank.py, legacy_salus_zkre/verify.py. Verifier uses the local enrolled reference CDI public key, expected challenge and subject, disclosed samples and coherent bank; S1/S2 checks and health/seed policy follow. Independently supplied trusted profile data supports endorsement comparison, not production endorsement authentication/revocation. No implicit minimum entropy floor. Production DICE trust chain validation is not implemented.');
}
// 5 — outcome timeline
{
let s=base(5,'Recovery must not erase a past failure','The demo checks interval and seed history, not only the latest healthy reading.');
const rows=[{y:262,label:'Healthy run',a:'Healthy',b:'Healthy',c:'Healthy',v:'ACCEPT',bad:false},{y:386,label:'Failure + recovery',a:'Healthy',b:'Failure',c:'Recovered',v:'REJECT',bad:true},{y:510,label:'Bad seed history',a:'Bad seed',b:'Healthy',c:'Healthy',v:'REJECT',bad:true}];
rows.forEach(r=>{t(s,r.label,56,r.y+22,242,65,24,C.ink,true);let cells=[];[r.a,r.b,r.c].forEach((q,j)=>{const red=q==='Failure'||q==='Bad seed';let a=rect(s,322+j*213,r.y,173,78,red?C.rose:C.pale);t(s,q,334+j*213,r.y+24,150,40,23,red?C.red:C.teal,true);cells.push(a);});link(s,cells[0],cells[1]);link(s,cells[1],cells[2]);rect(s,1010,r.y,214,78,r.bad?C.red:C.teal);t(s,r.v,1034,r.y+22,174,43,27,C.white,true);link(s,cells[2],s.shapes.items[s.shapes.items.length-2]);});
t(s,'Known limits: dishonest reporting and post-conditioner Trojan output remain accepted.',56,616,1168,36,21,C.muted);
note(s,'Source: integration/legacy_salus_zkre/run.py, tests/test_v5.py. Seven scenarios: healthy and static-only accepted; static-only-bad-seed, failure-recovery, bad-seed rejected; lying-report and trojan accepted known limits. Timeline is a conceptual explanation of history semantics, not a literal instruction trace. Regression checks also reject invalid signature, key, nonce, subject and replay. Signed evidence does not prove unpredictability.');
}
// 6 — established demo/application boundary
{
let s=base(6,'The demos cover two parts of the story','Keep the application motivation connected to the verified Salus evidence path.');
t(s,'SALUS / QEMU · IMPLEMENTED',56,230,1150,32,18,C.teal,true);let aa=[];
[['Guest request','64-byte challenge'],['Trusted collection','Bank + test samples'],['Signed certificate','Salus signer'],['Host appraisal','Seven source scenarios']].forEach((z,i)=>aa.push(box(s,...z,56+296*i,279,260,109)));aa.slice(0,-1).forEach((a,i)=>link(s,a,aa[i+1]));
t(s,'HOST MODEL · APPLICATION FLOW',56,423,1150,32,18,C.blue,true);let bb=[];
[['Consumer keygen','Key-bound evidence'],['Verifier accepts','Evidence + policy'],['Encrypted secret','Relying party releases'],['Consumer decrypts','Round trip completes']].forEach((z,i)=>bb.push(box(s,...z,56+296*i,469,260,109,C.blue)));bb.slice(0,-1).forEach((a,i)=>link(s,a,bb[i+1],'right','left',C.blue));
t(s,'Remaining Salus link: private guest key generation + secret-return transport.',56,611,1168,40,23,C.ink,true);
note(s,'Sources: integration/demo.py and integration/legacy_salus_zkre/run.py; exact prerequisites and run commands: integration/README.md. Host model already demonstrates key-bound evidence and encrypted secret release; this is not implemented inside the real Salus guest. Salus diagnostic uses synthetic entropy, disclosed samples, a fixed challenge and local reference key enrollment. Run: make -C integration demo; make -C integration test; .venv/bin/python integration/legacy_salus_zkre/prepare.py; .venv/bin/python integration/legacy_salus_zkre/run.py build; .venv/bin/python integration/legacy_salus_zkre/run.py demo. Architecture: docs/integration_specification.md.');
}
// Preparation and live execution
function command(s,str,y,h=60,size=23){rect(s,56,y,1168,h,C.ink);t(s,str,76,y+13,1128,h-18,size,C.white);}
{
let s=base(0,'Demo preparation','Validated host: Apple Silicon. Complete the toolchain and Salus setup before the session.');
let a=box(s,'Repository + history','Use the main branch',56,226,350,105);let b=box(s,'Toolchain + packages','Spike, RV64 GCC, pk, libsodium',466,226,350,105);let c=box(s,'Salus + QEMU','Pinned setup in the run guide',876,226,348,105);link(s,a,b);link(s,b,c);
command(s,'git clone --branch main https://github.com/joseramasa/zkae.git',369,61,23);
command(s,'cd zkae\npython3 -m venv .venv\n.venv/bin/python -m pip install -r integration/requirements.txt',445,124,22);
t(s,'First-time Salus setup: integration/README.md → Real Salus baseline → ZKee in real Salus',56,596,1168,53,23,C.ink,true);
note(s,'Source: integration/README.md. Use authorized Quside GitHub access while the repository is private. Clone without --depth: integration needs git object 1480c5f0b16eba1f0709bec42279c6b2825e95f9. The run guide contains exact pinned Bazel checksum, QEMU 10.0.0 configuration, baseline setup and diagnostic build-legacy-zkre configuration. Dependencies include GLib, pixman, pkg-config, Ninja and Python 3.12. Toolchain paths on other hosts require configuration; the diagnostic build runner currently targets Apple Silicon. These slides are the presentation run sequence, not a replacement for first-time setup.');
}
{
let s=base(0,'Demo 1: key generation and secret release','Folder: demos/1-key-secret-release/   •   Start from the repository root after prerequisite setup.');
command(s,'cd demos/1-key-secret-release\nmake build\nmake run',218,118,25);
let a=box(s,'Spike capture','RV64 instructions + bank',56,343,260,114);let b=box(s,'Model consumer','Key generation + proof',352,343,260,114);let c=box(s,'Verifier + RP','Accept and encrypt secret',648,343,260,114);let d=box(s,'Consumer decrypts','Secret round trip succeeds',944,343,280,114);link(s,a,b);link(s,b,c);link(s,c,d);
t(s,'Expected: “13 verdicts matched; secret-release round trip passed.”',56,492,1168,56,27,C.teal,true);
t(s,'Also covers checkpoint degradation, recovery, missed checkpoints and replay controls.',56,559,1168,49,23,C.muted);
t(s,'Output: integration/build/results.json',56,616,1168,36,22,C.blue,true);
note(s,'Launcher: demos/1-key-secret-release/Makefile. Source: integration/demo.py and integration/README.md. This existing host-model demo uses real COSE Ed25519 signatures with a simplified model DICE chain and deterministic test data. It does not execute consumer key generation in a real TVM. Artifacts: integration/build/results.json, keygen-evidence.cbor, sealed-secret.bin. Open results.json to show passed/expected/accepted for each scenario.');
}
{
let s=base(0,'Demo 2: Salus signed evidence','Folder: demos/2-salus-evidence/   •   Start from the repository root after prerequisite setup.');
command(s,'cd demos/2-salus-evidence\nmake build\nmake run',218,118,25);
let a=box(s,'Reference boot','Local key enrollment',56,343,260,114);let b=box(s,'Scenario boots','Guest request + certificate',352,343,260,114);let c=box(s,'Host verifier','Signature, binding, policy',648,343,260,114);let d=box(s,'Cross-check','QEMU / Spike byte equality',944,343,280,114);link(s,a,b);link(s,b,c);link(s,c,d);
t(s,'Expected: seven source scenarios with QEMU / Spike byte equality.',56,492,1168,56,27,C.teal,true);
t(s,'Synthetic samples, fixed challenge and local reference-key enrollment.',56,559,1168,49,23,C.muted);
t(s,'Output: integration/build/legacy-salus-zkre-results.json',56,616,1168,36,22,C.blue,true);
note(s,'Launcher: demos/2-salus-evidence/Makefile. Its build target prepares and builds the existing implementation, including the Spike comparison backend. Complete the documented QEMU build-legacy-zkre configuration first. Synthetic samples, fixed challenge and local reference-key enrollment. Source: integration/legacy_salus_zkre/run.py, prepare.py; integration/README.md. Build before the meeting. On a verified prepared build, only the demo command is needed live. The runner checks build hashes and rejects stale builds. It boots one reference enrollment plus seven scenarios, validates request failures and direct guest opcode denial, and checks byte equality against Spike. The challenge and entropy are synthetic regression inputs; locally enrolled reference CDI key rather than full production DICE chain.');
}
await(await PresentationFile.exportPptx(p)).save(path.join(out,'legacy-concept.pptx'));
console.log('Created sixteen concept and demo slides.');
