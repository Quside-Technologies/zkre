.section .text.init
.globl _start
_start:
  la sp, stack_top
  la t0, trap_handler
  csrw mtvec,t0
  call main
1: j 1b
.align 2
trap_handler:
  addi sp,sp,-16
  sd t0,0(sp)
  sd t1,8(sp)
  csrr t0,mcause
  la t1,trap_cause
  sd t0,0(t1)
  csrr t0,mepc
  addi t0,t0,4
  csrw mepc,t0
  ld t0,0(sp)
  ld t1,8(sp)
  addi sp,sp,16
  mret
.section .bss
.align 4
stack: .space 16384
stack_top:
