#include <stdint.h>
volatile uint64_t tohost __attribute__((section(".tohost"),aligned(64)));
volatile uint64_t fromhost __attribute__((section(".tohost"),aligned(64)));
volatile uint64_t trap_cause;
static void text(const char *p,uint64_t n) {
  volatile uint64_t call[8] __attribute__((aligned(16)))={64,1,(uint64_t)p,n};
  __asm__ volatile("fence rw,rw" ::: "memory");
  tohost=(uint64_t)call;
  while(!fromhost) {}
  fromhost=0;
}
static void hex(uint64_t v) {
  char b[17]; const char *digits="0123456789abcdef";
  for(int i=15;i>=0;--i){b[i]=digits[v&15];v>>=4;} b[16]='\n';text(b,17);
}
static uint64_t ctrl(uint64_t op,uint64_t arg) {
  uint64_t r;__asm__ volatile(".insn r 0x0b,3,1,%0,%1,%2":"=r"(r):"r"(op),"r"(arg):"memory");return r;
}
static uint64_t est(uint64_t i) {
  uint64_t r;__asm__ volatile(".insn r 0x0b,1,1,%0,%1,x0":"=r"(r):"r"(i):"memory");return r;
}
static void check(int yes) { if(!yes){tohost=3;for(;;){}} }
int main(void) {
  uint64_t r;
  // Pure CSR reads are illegal; the trap must not consume an entropy sample.
  __asm__ volatile("csrr %0,0x015":"=r"(r));check(trap_cause==2);
  uint64_t index=0;
  __asm__ volatile(".insn r 0x0b,2,1,%0,%1,x0":"=r"(r):"r"(index));check(r==2);
  // Reserved nonzero rs2 must trap rather than alias a read operation.
  trap_cause=0;
  uint64_t bad_selector=1;
  __asm__ volatile(".insn r 0x0b,1,1,%0,%1,%2":"=r"(r):"r"(index),"r"(bad_selector));
  check(trap_cause==2);
  __asm__ volatile("csrrw %0,0x015,x0":"=r"(r));hex(r); // no transaction
  check(ctrl(0,0xabcdef)==0);check(ctrl(0,0)==1); // cannot replace active state
  // Zicsr write-only forms suppress CSR read side effects, unlike CSRRS/RC.
  __asm__ volatile("csrrw x0,0x015,x0\ncsrrwi x0,0x015,0" ::: "memory");
  __asm__ volatile("csrrw %0,0x015,x0":"=r"(r));hex(r);
  __asm__ volatile("csrrwi %0,0x015,0":"=r"(r));hex(r);
  uint64_t one=1;
  __asm__ volatile("csrrs %0,0x015,%1":"=r"(r):"r"(one));hex(r);
  __asm__ volatile("csrrc %0,0x015,%1":"=r"(r):"r"(one));hex(r);
  __asm__ volatile("csrrsi %0,0x015,1":"=r"(r));hex(r);
  __asm__ volatile("csrrci %0,0x015,1":"=r"(r));hex(r);
  // Diagnostic oracle knows this discarded deterministic sample. Real secret
  // collectors must not discard samples needed for their own recomputation.
  __asm__ volatile("csrrsi x0,0x015,1" ::: "memory");
  check(ctrl(1,0)==0);check(ctrl(1,0)==1);check(ctrl(0,0)==1);
  uint64_t saved=est(7);
  __asm__ volatile("csrrw %0,0x015,x0":"=r"(r)); // frozen bank must not change
  check(est(7)==saved);
  for(uint64_t i=0;i<16;++i) hex(est(i));
  check(ctrl(2,0)==0);check(est(0)==0);check(ctrl(2,0)==1);
  check(ctrl(0,1)==0);check(ctrl(3,0)==0);check(ctrl(1,0)==1);
  tohost=1;for(;;){}
}
