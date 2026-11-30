/* Compiled RISC-V driver for the reviewed four-instruction ZKee profile. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define OPST(status) (((status) >> 30) & 0x3)
#define CTRL_STATUS(status) (((status) >> 60) & 0xf)
#define CTRL_GENERATION(status) ((status) & 0x0fffffffffffffffUL)
#define SAMPLE(status) ((status) & 0xffff)
#define ES16 2
#define CTRL_OK 0

#define CTRL_TXN_BEGIN 0
#define CTRL_CTX_ABSORB 1
#define CTRL_TXN_SEAL 2
#define CTRL_CAPTURE_TXN 3
#define CTRL_CAPTURE_SOURCE 4

#define EST_INDICES 20
#define INFO_INDICES 4
#define DRAWS 8

static const uint8_t NONCE[16] = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
};
static const uint8_t OPERATION[] = "keygen/tls-ephemeral";

static inline unsigned long zkae_rnd(unsigned long flags, unsigned long context)
{
    unsigned long rd;
    asm volatile(".insn r 0x0b, 0x0, 0x00, %0, %1, %2"
                 : "=r"(rd) : "r"(flags), "r"(context));
    return rd;
}
static inline unsigned long zkae_est(unsigned long index)
{
    unsigned long rd;
    asm volatile(".insn r 0x0b, 0x1, 0x00, %0, %1, x0" : "=r"(rd) : "r"(index));
    return rd;
}
static inline unsigned long zkae_info(unsigned long index)
{
    unsigned long rd;
    asm volatile(".insn r 0x0b, 0x2, 0x00, %0, %1, x0" : "=r"(rd) : "r"(index));
    return rd;
}
static inline unsigned long zkae_ctrl(unsigned long operation, unsigned long operand)
{
    unsigned long rd;
    asm volatile(".insn r 0x0b, 0x3, 0x00, %0, %1, %2"
                 : "=r"(rd) : "r"(operation), "r"(operand));
    return rd;
}

static uint64_t load_be64_padded(const uint8_t *p, size_t n)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i)
        value = (value << 8) | (i < n ? p[i] : 0);
    return value;
}

static int begin_transaction(void)
{
    uint8_t context[2 + sizeof(NONCE) + 2 + sizeof(OPERATION) - 1];
    size_t at = 0;
    context[at++] = 0;
    context[at++] = sizeof(NONCE);
    memcpy(context + at, NONCE, sizeof(NONCE));
    at += sizeof(NONCE);
    size_t operation_len = sizeof(OPERATION) - 1;
    context[at++] = (operation_len >> 8) & 0xff;
    context[at++] = operation_len & 0xff;
    memcpy(context + at, OPERATION, operation_len);
    at += operation_len;

    if (CTRL_STATUS(zkae_ctrl(CTRL_TXN_BEGIN, at)) != CTRL_OK)
        return -1;
    for (size_t offset = 0; offset < at; offset += 8) {
        size_t remaining = at - offset;
        uint64_t word = load_be64_padded(context + offset,
                                         remaining < 8 ? remaining : 8);
        if (CTRL_STATUS(zkae_ctrl(CTRL_CTX_ABSORB, word)) != CTRL_OK)
            return -1;
    }
    return CTRL_STATUS(zkae_ctrl(CTRL_TXN_SEAL, 0)) == CTRL_OK ? 0 : -1;
}

static void print_evidence(void)
{
    printf("EVIDENCE ");
    for (unsigned long i = 0; i < EST_INDICES; ++i)
        printf("%016lx", zkae_est(i));
    for (unsigned long i = 0; i < INFO_INDICES; ++i)
        printf("%016lx", zkae_info(i));
    printf("\n");
    printf("FORMAT version=0x%04lx words=%lu lifecycle=%lu\n",
           (zkae_info(0) >> 48) & 0xffff,
           ((zkae_info(0) >> 24) & 0xff) + ((zkae_info(0) >> 16) & 0xff),
           (zkae_info(0) >> 8) & 0xff);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "source") == 0) {
        /* Exercise source-wide continuous state before checkpointing it. The
         * source capture remains unbound to this transaction and carries a
         * zero binding, but its interval summary covers these deliveries. */
        if (begin_transaction() != 0) return 2;
        for (int i = 0; i < 3; ++i) {
            unsigned long st = zkae_rnd(0, 0xd00d0000UL + (unsigned long)i);
            if (OPST(st) != ES16) return 1;
        }
        unsigned long cap = zkae_ctrl(CTRL_CAPTURE_SOURCE, 0);
        if (CTRL_STATUS(cap) != CTRL_OK) return 2;
        printf("CAPTURE status=%lu generation=%lu\n",
               CTRL_STATUS(cap), CTRL_GENERATION(cap));
        print_evidence();
        return 0;
    }

    if (begin_transaction() != 0) return 2;
    printf("SAMPLES");
    for (int i = 0; i < DRAWS; ++i) {
        unsigned long st = zkae_rnd(0, 0xcafe0000UL + (unsigned long)i);
        if (OPST(st) != ES16) {
            printf("\nERROR zkae.rnd returned OPST=%lu\n", OPST(st));
            return 1;
        }
        printf(" %04lx", SAMPLE(st));
    }
    printf("\n");

    unsigned long cap = zkae_ctrl(CTRL_CAPTURE_TXN, 0);
    if (CTRL_STATUS(cap) != CTRL_OK) return 2;
    printf("CAPTURE status=%lu generation=%lu\n",
           CTRL_STATUS(cap), CTRL_GENERATION(cap));

    /* Capture is terminal and immutable. The first draw must now fail. Then
     * mutate live state with a second transaction before reading the frozen
     * bank; the printed evidence must still describe the first transaction. */
    printf("POST_CAPTURE_OPST %lu\n", OPST(zkae_rnd(0, 0)));
    if (begin_transaction() != 0) return 2;
    (void)zkae_rnd(0, 0xfeedUL);

    print_evidence();
    return 0;
}
