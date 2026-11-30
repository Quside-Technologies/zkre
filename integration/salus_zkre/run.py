"""Build/run the real Salus diagnostic slice, with explicit LAB enrollment.

No networking, monitor, migration or production keys. Output stays in build/.
"""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import signal
import subprocess
import sys
from nacl.exceptions import BadSignatureError

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from salus_zkre.prepare import BUILD, SALUS, QEMU, PINS, MANIFEST
from salus_zkre.verify import DiagnosticVerifier, payload_from_certificate

NONCE = bytes([0x5a]) * 64


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def run_logged(command, label, cwd, env=None, timeout=1200):
    path = BUILD / f'salus-zkre-{label}.log'
    with path.open('w') as output:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGTERM)
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            raise RuntimeError(f'Timeout; see {path}') from None
    if code: raise RuntimeError(f'Exit {code}; see {path}\n{path.read_text(errors="replace")[-6000:]}')
    return path.read_text(errors='replace')


def sources():
    manifest = json.loads(MANIFEST.read_text())
    for name, expected in manifest.items():
        if digest(Path(name)) != expected: raise RuntimeError(f'Changed generated source: {name}')
    for repo, pin in ((SALUS,PINS['salus']), (QEMU,PINS['qemu_salus_baseline'])):
        if subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip() != pin['revision']:
            raise RuntimeError('Upstream checkout moved')
        changed = subprocess.check_output(['git','diff','HEAD','--name-only'],cwd=repo,text=True).splitlines()
        allowed = {str(Path(p).relative_to(repo)) for p in manifest if Path(p).is_relative_to(repo)}
        if repo == SALUS: allowed.update(('lds.bzl','src/salus_lds.tmpl'))
        if set(changed) - allowed: raise RuntimeError('Unexpected upstream source changes')
    from salus_baseline import PORTABILITY_REPLACEMENTS
    for name, replacements in PORTABILITY_REPLACEMENTS.items():
        expected = subprocess.check_output(['git','show',f'HEAD:{name}'],cwd=SALUS,text=True)
        for old,new in replacements: expected = expected.replace(old,new)
        if (SALUS/name).read_text() != expected: raise RuntimeError('Portability patch changed')
        manifest[str(SALUS/name)] = digest(SALUS/name)
    for name in ('rice','sbi-rs'):
        if subprocess.check_output(['git','status','--porcelain'],cwd=SALUS/name,text=True):
            raise RuntimeError('Submodule has local edits')
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def artifacts():
    return {str(p.relative_to(BUILD)): digest(p) for p in (
        SALUS/'bazel-bin/salus', SALUS/'bazel-bin/test-workloads/tellus_guestvm',
        QEMU/'build-zkre/qemu-system-riscv64')}


def build_command(system=None, machine=None):
    system = system or platform.system()
    machine = machine or platform.machine()
    command = [str(BUILD/'tools/bazel'), '--batch', f'--output_user_root={BUILD / "bazel-cache"}',
               'build', '//:salus-all', '--jobs=4']
    if (system, machine) == ('Darwin', 'arm64'):
        command += [f'--override_repository=aarch64-macos_riscv64_elf_toolchain={HERE.parent / "salus_macos_toolchain"}',
                    '--host_cpu=darwin', '--cpu=darwin']
    elif (system, machine) != ('Linux', 'x86_64'):
        raise RuntimeError('Build recipe supports Linux x86_64 or macOS arm64 only')
    return command


def build():
    run_logged(build_command(), 'build', SALUS)
    run_logged(['ninja', '-C', 'build-zkre', '-j4', 'qemu-system-riscv64'], 'qemu-build', QEMU)
    record = {'sources': sources(), 'artifacts': artifacts(), 'pins': PINS}
    (BUILD/'salus-zkre-build.json').write_text(json.dumps(record, indent=2)+'\n')
    print('Experimental Salus and QEMU build recorded.')


def boot(label, faults=None):
    env = {k: v for k,v in os.environ.items() if not k.startswith(('ZKAE_','ZKRE_'))}
    env.update(faults or {})
    env.setdefault('ZKRE_LAB_SSEED','1')
    cmd = [str(QEMU/'build-zkre/qemu-system-riscv64'),
        '-M','virt,aia=aplic-imsic,aia-guests=5', '-cpu',
        'rv64,zkr=true,v=on,vlen=256,elen=64,smaia=true,ssaia=true,sscofpmf=true,smstateen=true',
        '-smp','2','-m','2048','-display','none','-serial','stdio','-monitor','none','-nic','none',
        '-kernel','bazel-bin/salus',
        '-device','guest-loader,kernel=bazel-bin/test-workloads/tellus_guestvm,addr=0xc0200000',
        '-device','riscv-iommu-pci,vendor-id=0x1efd,device-id=0xedf1']
    log = run_logged(cmd, label, SALUS, env, 120)
    if re.search(r'^FAIL:|\bpanic(?:ked)?\b', log, re.M|re.I) or 'Guest VM requested shutdown' not in log:
        raise RuntimeError(f'Guest failure in {label}')
    for marker in ('test attestation', 'test zkre', 'zkre bad request pointer rejected',
                   'zkre unsupported format rejected', 'zkre direct guest opcodes denied', 'zkre direct guest seed denied'):
        if f'PASS: {marker}' not in log: raise RuntimeError(f'Missing {marker}')
    certs = re.findall(r'^ZKRE_CERT ([0-9a-f]+)\s*$', log, re.M)
    keys = re.findall(r'^ZKRE_ISSUER ([0-9a-f]{64})\s*$', log, re.M)
    if not certs and 'ZKRE_COLLECTION_REJECTED' in log: return None, None
    if len(certs) != 1 or not keys: raise RuntimeError('Missing/ambiguous diagnostic evidence')
    return bytes.fromhex(certs[0]), bytes.fromhex(keys[-1])


def demo():
    record=json.loads((BUILD/'salus-zkre-build.json').read_text())
    if record['sources']!=sources() or record['artifacts']!=artifacts(): raise RuntimeError('Stale build; rebuild')
    reference,issuer=boot('reference')
    subject=int.from_bytes(payload_from_certificate(reference,issuer)[72:80],'big')
    results=[]
    for name,script,expected in (
        ('healthy','',True),('wait','WEWEWEWEWEWEWEWE',True),
        ('bist-recovery','EEBEEEEEEE',False),('dead','EED',None),
        ('timeout','W'*64,None),('lying-report','L'*8,True),('trojan','T'*8,True)):
        cert,_=boot(name,{'ZKRE_TEST_SCRIPT':script})
        if expected is None:
            if cert is not None: raise RuntimeError(f'Unexpected certificate: {name}')
            results.append(dict(scenario=name,certificate=False,accepted=False))
        else:
            if cert is None: raise RuntimeError(f'Missing certificate: {name}')
            verifier=DiagnosticVerifier(issuer,subject)
            result=verifier.verify(cert,NONCE)
            if result['accepted']!=expected: raise RuntimeError(f'Wrong verdict: {name}')
            # Check delivery itself independently, not just hashes of self-reported samples.
            attempts=[]
            for i in range(64):
                c=script[i] if i<len(script) else 'E'
                if c in 'WBD': continue
                attempts.append(0xdead if c=='L' else (i+1)^0xbeef if c=='T' else (0x1234+(i+1)*0x101)&65535)
                if len(attempts)==8: break
            if result['samples']!=attempts: raise RuntimeError('seed read side effects differ')
            for bad_cert,bad_nonce,bad_key,bad_subject in (
                (cert,bytes(64),issuer,subject),
                (cert[:-1]+bytes([cert[-1]^1]),NONCE,issuer,subject),
                (cert,NONCE,bytes(32),subject),(cert,NONCE,issuer,subject+1)):
                try: DiagnosticVerifier(bad_key,bad_subject).verify(bad_cert,bad_nonce)
                except (ValueError,BadSignatureError): pass
                else: raise RuntimeError('Negative control accepted')
            try: verifier.verify(cert,NONCE)
            except ValueError: pass
            else: raise RuntimeError('Replay accepted')
            (BUILD/f'salus-zkre-{name}.der').write_bytes(cert)
            results.append(dict(scenario=name,certificate=True,**result))
        print(name,results[-1],flush=True)
    report=dict(results=results,build=record,issuer=issuer.hex(),
        scope='public-sample seed diagnostic; separate local reference-key enrollment',
        full_dice_chain_verified=False,guest_keygen=False,continuous_monitor=False,
        delegation='LAB reset-policy SSEED fixture; production requires explicit M firmware policy')
    (BUILD/'salus-zkre-results.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage',choices=('build','demo'))
    args=parser.parse_args()
    {'build':build,'demo':demo}[args.stage]()
