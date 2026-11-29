#define main baseline_main
#include "demo.c"
#undef main
int main(void) {
  // Full 64-byte nonce plus protected subject, length-delimited by the collector.
  unsigned char context[76]={0}; context[1]=64;
  for(int i=2;i<66;++i) { context[i]='Z'; }
  context[67]=8;context[75]=2;
  check(ctrl(4,76)==0);
  uint64_t r;
  trap_cause=0;
  __asm__ volatile("csrrw %0,0x015,x0":"=r"(r));check(trap_cause==2);
  check(ctrl(6,0)==1);
  for(int i=0;i<76;i+=8) {
    uint64_t w=0;for(int j=0;j<8;++j)w=(w<<8)|(i+j<76?context[i+j]:0);
    check(ctrl(5,w)==0);
  }
  check(ctrl(6,0)==0);
  int count=0;
  for(int i=0;i<64 && count<8;++i) {
    __asm__ volatile("csrrw %0,0x015,x0":"=r"(r));
    if((r>>30)==2){hex(r&65535);++count;}
  }
  check(count==8);check(ctrl(1,0)==0);
  for(int i=0;i<16;++i)hex(est(i));
  check(ctrl(2,0)==0);tohost=1;for(;;){}
}
