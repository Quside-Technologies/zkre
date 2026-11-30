#ifndef ZKAE_IO_H
#define ZKAE_IO_H
#include <stdint.h>

enum { ZKAE_BEGIN, ZKAE_ABSORB, ZKAE_SEAL, ZKAE_CAPTURE_TXN,
       ZKAE_CAPTURE_SOURCE, ZKAE_RELEASE };
enum { ZKAE_EST_WORDS = 22, ZKAE_INFO_WORDS = 6, ZKAE_WORDS = 28 };

static inline uint64_t zkae_ctrl(uint64_t operation, uint64_t operand) {
    uint64_t rd;
    __asm__ volatile(".insn r 0x0b, 3, 0, %0, %1, %2"
                     : "=r"(rd) : "r"(operation), "r"(operand) : "memory");
    return rd;
}
static inline uint64_t zkae_rnd(uint64_t context) {
    uint64_t rd;
    __asm__ volatile(".insn r 0x0b, 0, 0, %0, x0, %1"
                     : "=r"(rd) : "r"(context) : "memory");
    return rd;
}
static inline uint64_t zkae_est(uint64_t index) {
    uint64_t rd;
    __asm__ volatile(".insn r 0x0b, 1, 0, %0, %1, x0"
                     : "=r"(rd) : "r"(index) : "memory");
    return rd;
}
static inline uint64_t zkae_info(uint64_t index) {
    uint64_t rd;
    __asm__ volatile(".insn r 0x0b, 2, 0, %0, %1, x0"
                     : "=r"(rd) : "r"(index) : "memory");
    return rd;
}
static inline unsigned zkae_status(uint64_t word) { return word >> 60; }
#endif
