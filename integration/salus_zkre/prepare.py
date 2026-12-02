# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
"""Pinned seed-based QEMU/Salus overlays; refuse unknown local modifications."""
import json
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
INTEGRATION = HERE.parent
BUILD = INTEGRATION / 'build'
SALUS = BUILD / 'salus-zkre'
QEMU = BUILD / 'qemu-zkre'
PINS = json.loads((INTEGRATION / 'upstreams.json').read_text())
MANIFEST = BUILD / 'salus-zkre-materialized.json'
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
    root = INTEGRATION.parent / 'zkre'
    install(QEMU, 'target/riscv/zkre_engine.h', (root/'engine.h').read_text())
    install(QEMU, 'target/riscv/zkre_source.h', (root/'source.h').read_text().replace('"engine.h"','"zkre_engine.h"'))
    for name in ('qemu_model.cpp','qemu_helper.c'):
        install(QEMU, 'target/riscv/'+name.replace('qemu_', 'zkre_'), (HERE/name).read_text())
    install(QEMU, 'target/riscv/insn_trans/trans_zkre.c.inc', (HERE/'qemu_translate.c.inc').read_text())
    modify(QEMU, 'target/riscv/cpu.h', [('struct CPUArchState {', 'struct CPUArchState {\n    void *zkre_state;\n    bool zkre_disabled;')])
    modify(QEMU, 'target/riscv/cpu.c', [
        ('static void riscv_cpu_reset_hold(Object *obj, ResetType type)', 'extern void zkre_model_reset(void **state);\n\nstatic void riscv_cpu_reset_hold(Object *obj, ResetType type)'),
        ('    if (mcc->parent_phases.hold) {', '    if (env->zkre_state) { env->zkre_disabled = true; }\n    zkre_model_reset(&env->zkre_state);\n    if (mcc->parent_phases.hold) {'),
        ('    pmp_unlock_entries(env);', '    /* LAB ONLY: emulate explicit M-firmware delegation, never guest access. */\n    env->mseccfg &= ~(MSECCFG_SSEED | MSECCFG_USEED);\n    if (g_strcmp0(g_getenv("ZKRE_LAB_SSEED"), "1") == 0) { env->mseccfg |= MSECCFG_SSEED; }\n    pmp_unlock_entries(env);')])
    modify(QEMU, 'target/riscv/machine.c', [
        ('const VMStateDescription vmstate_riscv_cpu = {', 'static int zkre_no_save(void *opaque) { return -ENOTSUP; }\nconst VMStateDescription vmstate_riscv_cpu = {'),
        ('    .post_load = riscv_cpu_post_load,', '    .pre_save = zkre_no_save,\n    .post_load = riscv_cpu_post_load,'),
        ('static int riscv_cpu_post_load(void *opaque, int version_id)\n{', 'static int riscv_cpu_post_load(void *opaque, int version_id)\n{\n    return -ENOTSUP; /* dedicated laboratory build has no secure migration */')])
    csr = original(QEMU, 'target/riscv/csr.c')
    start=csr.index('static RISCVException rmw_seed(')
    end=csr.index('\n}',start)+2
    replacement = 'extern bool zkre_model_can_read(void **state, uint64_t hart);\nextern uint64_t zkre_model_seed(void **state, uint64_t hart);\nstatic RISCVException rmw_seed(CPURISCVState *env, int csrno,\n                               target_ulong *ret_value,\n                               target_ulong new_value,\n                               target_ulong write_mask)\n{\n    /* Native seed predicate and op_helper preserve privilege and write intent. */\n    if (env->zkre_disabled || env->debugger || env->misa_mxl != MXL_RV64) {\n        return RISCV_EXCP_ILLEGAL_INST;\n    }\n    /* CSRRW[I] rd=x0 has no read side effect. CSRRS/RC rd=x0 still reads. */\n    if (!ret_value) { return RISCV_EXCP_NONE; }\n    if (!zkre_model_can_read(&env->zkre_state, env->mhartid)) {\n        return RISCV_EXCP_ILLEGAL_INST;\n    }\n    *ret_value = zkre_model_seed(&env->zkre_state, env->mhartid);\n    return RISCV_EXCP_NONE;\n}'
    install(QEMU,'target/riscv/csr.c',csr[:start]+replacement+csr[end:])
    install(QEMU,'target/riscv/helper.h',original(QEMU,'target/riscv/helper.h')+'\nDEF_HELPER_4(zkre, tl, env, tl, tl, i32)\n')
    install(QEMU,'target/riscv/insn32.decode',original(QEMU,'target/riscv/insn32.decode')+'\n'+'\n'.join(f'zkre_{name} 0000001 ..... ..... {op:03b} ..... 0001011 @r' for op,name in ((1,'est'),(2,'info'),(3,'ctrl')))+'\n')
    modify(QEMU,'target/riscv/translate.c',[('#include "insn_trans/trans_rvzicond.c.inc"','#include "insn_trans/trans_rvzicond.c.inc"\n#include "insn_trans/trans_zkre.c.inc"')])
    install(QEMU,'target/riscv/meson.build',original(QEMU,'target/riscv/meson.build')+"\nadd_languages('cpp', required: true, native: false)\nzkre_sodium = dependency('libsodium', required: true)\nzkre_core = static_library('zkre-core', 'zkre_model.cpp', dependencies: zkre_sodium,\n                          implicit_include_directories: false)\nriscv_ss.add(files('zkre_helper.c'), declare_dependency(link_with: zkre_core, dependencies: zkre_sodium))\n")


def prepare_salus():
    patch = str(INTEGRATION / 'patches/salus-portable-linker.patch')
    if subprocess.run(['git','apply','--reverse','--check',patch],cwd=SALUS,capture_output=True).returncode:
        subprocess.run(['git','apply','--check',patch],cwd=SALUS,check=True)
        subprocess.run(['git','apply',patch],cwd=SALUS,check=True)
    install(SALUS, 'src/zkre.rs', (HERE / 'collector.rs').read_text())
    modify(SALUS, 'src/main.rs', [('mod vm_pmu;', 'mod vm_pmu;\n#[path = "zkre.rs"]\nmod zkre;')])
    modify(SALUS, 'u-mode-api/src/cert.rs', [('    pub msmt_regs: [MeasurementRegisterSha384; MSMT_REGISTERS],',
        '    pub msmt_regs: [MeasurementRegisterSha384; MSMT_REGISTERS],\n    /// Zero for ordinary evidence; tagged private lab payload otherwise.\n    pub zkre: [u8; 232],')])
    modify(SALUS, 'src/vm.rs', [
        ('                    cert_size as usize,\n                )', '                    cert_size as usize,\n                    active_pages,\n                )'),
        ('        _request_data_addr: u64,\n        _evidence_format: u64,', '        request_data_addr: u64,\n        evidence_format: u64,'),
        ('        certout_len: usize,\n    ) -> EcallResult<u64> {', '        certout_len: usize,\n        active_pages: &ActiveVmPages<T>,\n    ) -> EcallResult<u64> {'),
        ('        let csr_gpa = RawAddr::guest(csr_guest_addr, self.page_owner_id());', '''        let zkre = if evidence_format == crate::zkre::FORMAT {
            let mut nonce = [0u8; 64];
            active_pages.copy_from_guest(&mut nonce, RawAddr::guest(request_data_addr, self.page_owner_id()))
                .map_err(EcallError::from)?;
            crate::zkre::collect(&nonce, self.page_owner_id().raw())
                .map_err(|_| EcallError::Sbi(SbiError::Failed))?
        } else if evidence_format == sbi_rs::EvidenceFormat::DiceTcbInfo as u64 {
            [0u8; 232]
        } else {
            return Err(EcallError::Sbi(SbiError::NotSupported));
        };
        let csr_gpa = RawAddr::guest(csr_guest_addr, self.page_owner_id());'''),
        ('            certout_len,\n        )?)', '            certout_len,\n            zkre,\n        )?)'),
    ])
    modify(SALUS, 'src/umode.rs', [
        ('        certout_len: usize,\n    ) -> Result<u64, Error> {', '        certout_len: usize,\n        zkre: [u8; 232],\n    ) -> Result<u64, Error> {'),
        ('u_mode_api::cert::MeasurementRegisters { msmt_regs }', 'u_mode_api::cert::MeasurementRegisters { msmt_regs, zkre }'),
        ('        let input_data = u_mode_api::cert::MeasurementRegisters', '''        // Out-of-band LAB enrollment only. Never trust this serial key in a
        // production evidence bundle. The runner pins it from a reference boot.
        print!("ZKRE_ISSUER ");
        for byte in attestation_mgr.attestation_current_cdi().public_key() { print!("{:02x}", byte); }
        println!();
        let input_data = u_mode_api::cert::MeasurementRegisters'''),
    ])
    modify(SALUS, 'u-mode/src/cert.rs', [
        ('    let tcb_info_extn = tcb_info', '''    if &evidence.zkre[..8] == b"ZKRESL01" {
        tcb_info.vendor_info = Some(der::asn1::OctetStringRef::new(&evidence.zkre)
            .map_err(Error::CsrParseFailed)?);
    }
    let tcb_info_extn = tcb_info'''),
    ])
    # Keep original ordinary attestation test, then exercise a private format
    # through the existing raw SBI dispatcher. No standard FID is invented.
    modify(SALUS, 'test-workloads/src/bin/guestvm.rs', [
        ('    test_runtest!("test attestation", { test_attestation() });', '    test_runtest!("test attestation", { test_attestation() });\n    test_runtest!("test zkre", { test_zkre() });'),
        ('fn test_attestation() -> TestResult {', (HERE / 'guest.rs').read_text() + '\nfn test_attestation() -> TestResult {'),
    ])


def main():
    BUILD.mkdir(exist_ok=True)
    for repo, key, local in ((SALUS,'salus',BUILD/'salus'), (QEMU,'qemu_salus_baseline',BUILD/'qemu')):
        pin=PINS[key]
        if not repo.exists():
            source=str(local) if (local/'.git').exists() else pin['repository']
            subprocess.run(['git','clone','--no-hardlinks',source,str(repo)],check=True)
            subprocess.run(['git','checkout','--detach',pin['revision']],cwd=repo,check=True)
        if subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()!=pin['revision']:
            raise RuntimeError(f'Wrong upstream revision: {repo}')
    subprocess.run(['git','submodule','update','--init'],cwd=SALUS,check=True)
    prepare_qemu()
    prepare_salus()
    inputs=list(HERE.glob('*'))+[INTEGRATION.parent/'zkre/engine.h',INTEGRATION.parent/'zkre/source.h']
    for path in inputs:
        if path.is_file(): GENERATED[str(path)]=hashlib.sha256(path.read_bytes()).hexdigest()
    MANIFEST.write_text(json.dumps(GENERATED,indent=2)+'\n')


if __name__ == '__main__': main()
