// Functional laboratory source; NOT a physical Zkr-conformant entropy source.
#include "engine.h"
#include "source.h"
#include <riscv/extension.h>
#include <riscv/csrs.h>
#include <riscv/trap.h>
#include <cstdlib>
#include <string>

namespace {
class Seed : public seed_csr_t {
  zkre::Engine &engine;
  mutable zkre::Source source;
  mutable bool write_only=false;
 public:
  Seed(processor_t &p, zkre::Engine &e):seed_csr_t(&p,CSR_SEED),engine(e) {}
  void verify_permissions(insn_t i,bool write) const override {
    seed_csr_t::verify_permissions(i,write);
    write_only=i.rd()==0 && (i.funct3()==1 || i.funct3()==5);
    // Narrow prototype owns only M-mode; do not attribute another privilege
    // context's reads to this transaction. Platform delegation is future work.
    if((engine.state==zkre::ACTIVE || engine.state==zkre::PREPARING) && state->prv!=PRV_M)
      throw trap_illegal_instruction(i.bits());
    if(!write_only && engine.state==zkre::PREPARING) throw trap_illegal_instruction(i.bits());
    if(!write_only && engine.exhausted()) throw trap_illegal_instruction(i.bits());
  }
  // Newer Spike separates the backing value for CSRRS/CSRRC from the
  // externally supplied read value. Writes to seed are ignored: this internal
  // RMW query must not consume a second sample. Intentionally no "override":
  // older supported Spike headers do not yet declare this virtual hook.
  virtual reg_t read_for_write() const noexcept { return 0; }
  reg_t read() const noexcept override {
    // Spike may internally call read() even for CSRRW[I] rd=x0. Zicsr
    // suppresses the architectural read in these forms: no delivered sample.
    if(write_only) return 0;
    return source.read(engine);
  }
 protected:
  bool unlogged_write(reg_t) noexcept override { return false; }
  reg_t written_value() const noexcept override { return 0; }
};
class Extension : public extension_t {
 public:
  zkre::Engine engine;
  const char *name() const override { return "zkre"; }
  void reset(processor_t &p) override {
    engine=zkre::Engine{}; engine.hart=p.get_id();
    p.get_state()->csrmap[CSR_SEED]=std::make_shared<Seed>(p,engine);
  }
  std::vector<insn_desc_t> get_instructions(const processor_t &) override;
  std::vector<disasm_insn_t*> get_disasms(const processor_t *) override { return {}; }
};
reg_t execute(processor_t *p,insn_t i,reg_t pc) {
  if(p->get_xlen()!=64 || p->get_state()->prv!=PRV_M || p->get_state()->v)
    throw trap_illegal_instruction(i.bits());
  auto &e=static_cast<Extension*>(p->get_extension("zkre"))->engine;
  auto &r=p->get_state()->XPR;
  uint64_t v=0,index=r[i.rs1()];
  if(i.funct3()==3) v=e.control(index,r[i.rs2()]);
  else if(i.funct3()==1) v=e.state==zkre::FROZEN && index<16?e.frozen[index]:0;
  else v=index==0?2:index==1?16:index==2?256:0;
  r.write(i.rd(),v); return pc+4;
}
std::vector<insn_desc_t> Extension::get_instructions(const processor_t &) {
  std::vector<insn_desc_t> out;
  // custom-0, funct7=1. No rnd instruction. Not a standard allocation.
  for(unsigned f:{1u,2u,3u}) out.push_back(insn_desc_t{
    0x0200000b|(f<<12),f==3?0xfe00707fu:0xfff0707fu,
    execute,execute,execute,execute,execute,execute,execute,execute});
  return out;
}
}
REGISTER_EXTENSION(zkre, [](){return new Extension;})
