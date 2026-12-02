# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
"""Materialize the pinned experimental adapters; never overwrite unknown edits.

Run after salus_baseline.py prepare and prepare_baseline.py. Uses a separate
Salus clone. QEMU source gets additive patches; its existing baseline binary
is preserved by using build-legacy-zkre/ for the experimental executable.
"""
import json
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
INTEGRATION = HERE.parent
BUILD = INTEGRATION / 'build'
SALUS = BUILD / 'legacy-salus-zkre'
QEMU = BUILD / 'qemu'
PINS = json.loads((INTEGRATION / 'upstreams.json').read_text())
MANIFEST = BUILD / 'legacy-salus-zkre-materialized.json'
GENERATED = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {}


def original(repo, name):
    return subprocess.check_output(['git', 'show', f'HEAD:{name}'], cwd=repo).decode()


def install(repo, name, value):
    dest = repo / name
    if dest.exists() and dest.read_text() != value:
        if hashlib.sha256(dest.read_bytes()).hexdigest() != GENERATED.get(str(dest)):
            try:
                old = original(repo, name)
            except subprocess.CalledProcessError:
                raise RuntimeError(f'Refusing to overwrite {dest}') from None
            if dest.read_text() != old:
                raise RuntimeError(f'Unknown modifications in {dest}; left untouched')
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists() or dest.read_text() != value:
        dest.write_text(value)
    GENERATED[str(dest)] = hashlib.sha256(dest.read_bytes()).hexdigest()
    MANIFEST.write_text(json.dumps(GENERATED, indent=2) + '\n')


def modify(repo, name, pairs):
    value = original(repo, name)
    for old, new in pairs:
        if value.count(old) != 1:
            raise RuntimeError(f'Ambiguous patch anchor in {name}: {old[:70]}')
        value = value.replace(old, new)
    install(repo, name, value)


def prepare_qemu():
    # Reuse EXACT executable model semantics, not a second hand-translated ISA.
    # This checks wiring against the independent Python oracle, not independence
    # of Spike and QEMU's entropy model implementation.
    core = (BUILD / 'baseline/spike/zkre_ext.cc').read_text()
    core = core[:core.index('zkae_t *self(processor_t *p)')]
    core = core.replace('#include <riscv/disasm.h>\n#include <riscv/extension.h>\n',
                        '#include <cstdint>\nusing reg_t = uint64_t;\nusing insn_bits_t = uint64_t;\n')
    core = core.replace('class zkae_t : public extension_t', 'class zkae_t')
    for line in (
        '  std::vector<insn_desc_t> get_instructions(const processor_t &) override;\n',
        '  std::vector<disasm_insn_t *> get_disasms(const processor_t * = nullptr) override;\n',
        '  const char *name() const override { return "zkae"; }\n',
        '  void reset(processor_t &) override { hard_reset(); }\n',
    ):
        if line not in core: raise RuntimeError('Spike adapter anchor changed')
        core = core.replace(line, '')
    core = core.replace('  zkae_t();', '  zkae_t();\n  void initialise() { hard_reset(); }')
    core += '''
} // anonymous namespace
extern "C" uint64_t zkre_model_exec(void **state, unsigned op, uint64_t a, uint64_t b) {
  if (!*state) {
    auto *fresh = new zkae_t;
    fresh->initialise(); // Spike calls reset after construction, including seed snapshot.
    *state = fresh;
  }
  auto *model = static_cast<zkae_t *>(*state);
  switch (op) {
    case 0: return model->rnd(a, b);
    case 1: return model->est(a);
    case 2: return model->info(a);
    case 3: return model->ctrl(a, b);
    default: std::abort();
  }
}
extern "C" void zkre_model_reset(void **state) {
  delete static_cast<zkae_t *>(*state);
  *state = nullptr;
}
'''
    install(QEMU, 'target/riscv/zkre_model.cpp', core)
    install(QEMU, 'target/riscv/legacy_zkre_helper.c', (HERE / 'qemu_helper.c').read_text())
    install(QEMU, 'target/riscv/insn_trans/trans_legacy_zkre.c.inc', (HERE / 'qemu_translate.c.inc').read_text())
    modify(QEMU, 'target/riscv/cpu.h', [('struct CPUArchState {', 'struct CPUArchState {\n    void *zkae_state; /* lab model, deliberately not migratable */\n    bool zkae_disabled; /* fail closed after reset; no persistent epoch provider */')])
    modify(QEMU, 'target/riscv/cpu.c', [('static void riscv_cpu_reset_hold(Object *obj, ResetType type)',
        'extern void zkre_model_reset(void **state);\n\nstatic void riscv_cpu_reset_hold(Object *obj, ResetType type)'),
        ('    if (mcc->parent_phases.hold) {', '    if (env->zkae_state) { env->zkae_disabled = true; }\n    zkre_model_reset(&env->zkae_state);\n    if (mcc->parent_phases.hold) {')])
    modify(QEMU, 'target/riscv/machine.c', [
        ('const VMStateDescription vmstate_riscv_cpu = {', '''static int zkae_no_save(void *opaque) { return -ENOTSUP; }

const VMStateDescription vmstate_riscv_cpu = {'''),
        ('    .post_load = riscv_cpu_post_load,', '    .pre_save = zkae_no_save, /* lab state has no secure migration protocol */\n    .post_load = riscv_cpu_post_load,'),
        ('static int riscv_cpu_post_load(void *opaque, int version_id)\n{', 'static int riscv_cpu_post_load(void *opaque, int version_id)\n{\n    return -ENOTSUP; /* reject incoming snapshots in this dedicated lab build */'),
    ])
    install(QEMU, 'target/riscv/helper.h', original(QEMU, 'target/riscv/helper.h') + '\nDEF_HELPER_4(zkae, tl, env, tl, tl, i32)\n')
    install(QEMU, 'target/riscv/insn32.decode', original(QEMU, 'target/riscv/insn32.decode') + '\n' + '\n'.join(
        f'zkae_{name} 0000000 ..... ..... {op:03b} ..... 0001011 @r' for op, name in enumerate(('rnd','est','info','ctrl'))) + '\n')
    modify(QEMU, 'target/riscv/translate.c', [('#include "insn_trans/trans_rvzicond.c.inc"',
        '#include "insn_trans/trans_rvzicond.c.inc"\n#include "insn_trans/trans_legacy_zkre.c.inc"')])
    install(QEMU, 'target/riscv/meson.build', original(QEMU, 'target/riscv/meson.build') + '''
# Experimental macOS/Linux system-emulator laboratory build.
add_languages('cpp', required: true, native: false)
zkae_sodium = dependency('libsodium', required: true)
# Do not put QEMU's root on the C++ include path: VERSION shadows <version>
# on case-insensitive macOS volumes.
zkae_core = static_library('zkae-core', 'zkre_model.cpp', dependencies: zkae_sodium,
                          implicit_include_directories: false)
riscv_ss.add(files('legacy_zkre_helper.c'), declare_dependency(link_with: zkae_core,
                                                       dependencies: zkae_sodium))
''')


def prepare_salus():
    patch = str(INTEGRATION / 'patches/salus-portable-linker.patch')
    if subprocess.run(['git','apply','--reverse','--check',patch],cwd=SALUS,capture_output=True).returncode:
        subprocess.run(['git','apply','--check',patch],cwd=SALUS,check=True)
        subprocess.run(['git','apply',patch],cwd=SALUS,check=True)
    install(SALUS, 'src/legacy_zkre.rs', (HERE / 'collector.rs').read_text())
    modify(SALUS, 'src/main.rs', [('mod vm_pmu;', 'mod vm_pmu;\n#[path = "legacy_zkre.rs"]\nmod zkae;')])
    modify(SALUS, 'u-mode-api/src/cert.rs', [('    pub msmt_regs: [MeasurementRegisterSha384; MSMT_REGISTERS],',
        '    pub msmt_regs: [MeasurementRegisterSha384; MSMT_REGISTERS],\n    /// Zero for ordinary evidence; tagged private lab payload otherwise.\n    pub zkae: [u8; 328],')])
    modify(SALUS, 'src/vm.rs', [
        ('                    cert_size as usize,\n                )', '                    cert_size as usize,\n                    active_pages,\n                )'),
        ('        _request_data_addr: u64,\n        _evidence_format: u64,', '        request_data_addr: u64,\n        evidence_format: u64,'),
        ('        certout_len: usize,\n    ) -> EcallResult<u64> {', '        certout_len: usize,\n        active_pages: &ActiveVmPages<T>,\n    ) -> EcallResult<u64> {'),
        ('        let csr_gpa = RawAddr::guest(csr_guest_addr, self.page_owner_id());', '''        let zkae = if evidence_format == crate::zkae::FORMAT {
            let mut nonce = [0u8; 64];
            active_pages.copy_from_guest(&mut nonce, RawAddr::guest(request_data_addr, self.page_owner_id()))
                .map_err(EcallError::from)?;
            crate::zkae::collect(&nonce, self.page_owner_id().raw())
                .map_err(|_| EcallError::Sbi(SbiError::Failed))?
        } else if evidence_format == sbi_rs::EvidenceFormat::DiceTcbInfo as u64 {
            [0u8; 328]
        } else {
            return Err(EcallError::Sbi(SbiError::NotSupported));
        };
        let csr_gpa = RawAddr::guest(csr_guest_addr, self.page_owner_id());'''),
        ('            certout_len,\n        )?)', '            certout_len,\n            zkae,\n        )?)'),
    ])
    modify(SALUS, 'src/umode.rs', [
        ('        certout_len: usize,\n    ) -> Result<u64, Error> {', '        certout_len: usize,\n        zkae: [u8; 328],\n    ) -> Result<u64, Error> {'),
        ('u_mode_api::cert::MeasurementRegisters { msmt_regs }', 'u_mode_api::cert::MeasurementRegisters { msmt_regs, zkae }'),
        ('        let input_data = u_mode_api::cert::MeasurementRegisters', '''        // Out-of-band LAB enrollment only. Never trust this serial key in a
        // production evidence bundle. The runner pins it from a reference boot.
        print!("ZKAE_ISSUER ");
        for byte in attestation_mgr.attestation_current_cdi().public_key() { print!("{:02x}", byte); }
        println!();
        let input_data = u_mode_api::cert::MeasurementRegisters'''),
    ])
    modify(SALUS, 'u-mode/src/cert.rs', [
        ('    let tcb_info_extn = tcb_info', '''    if &evidence.zkae[..8] == b"ZKEESL02" {
        tcb_info.vendor_info = Some(der::asn1::OctetStringRef::new(&evidence.zkae)
            .map_err(Error::CsrParseFailed)?);
    }
    let tcb_info_extn = tcb_info'''),
    ])
    # Keep original ordinary attestation test, then exercise a private format
    # through the existing raw SBI dispatcher. No standard FID is invented.
    modify(SALUS, 'test-workloads/src/bin/guestvm.rs', [
        ('    test_runtest!("test attestation", { test_attestation() });', '    test_runtest!("test attestation", { test_attestation() });\n    test_runtest!("test zkae", { test_zkae() });'),
        ('fn test_attestation() -> TestResult {', (HERE / 'guest.rs').read_text() + '\nfn test_attestation() -> TestResult {'),
    ])


def main():
    subprocess.run([sys.executable, str(INTEGRATION/'prepare_baseline.py')], check=True)
    if not SALUS.exists():
        baseline = BUILD/'salus'
        subprocess.run(['git','clone','--no-hardlinks',str(baseline),str(SALUS)], check=True)
        subprocess.run(['git','checkout','--detach',PINS['salus']['revision']], cwd=SALUS,check=True)
        for name in ('rice','sbi-rs'):
            subprocess.run(['git','config',f'submodule.{name}.url',str(baseline/name)],cwd=SALUS,check=True)
        subprocess.run(['git','-c','protocol.file.allow=always','submodule','update','--init'],cwd=SALUS,check=True)
    for repo, pin in ((SALUS, PINS['salus']), (QEMU, PINS['qemu_salus_baseline'])):
        actual = subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
        if actual != pin['revision']: raise RuntimeError(f'Wrong revision in {repo}')
    prepare_qemu()
    prepare_salus()


if __name__ == '__main__': main()
