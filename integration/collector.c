/* RV64 trusted-collector functional model, executed in Spike under pk.
 * This process models the manager's instruction path; pk does NOT isolate a
 * TVM from a TSM. A private FIFO/stdout is lab transport, not a guest ABI.
 * No command accepts an evidence buffer, domain selector, or signing key.
 */
#include "zkre_io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int active;
static unsigned draws;

static int hexbyte(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static int unhex(const char *in, uint8_t *out, size_t cap) {
    size_t n = strlen(in);
    if (n % 2 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n; i += 2) {
        int a = hexbyte(in[i]), b = hexbyte(in[i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i / 2] = (a << 4) | b;
    }
    return (int)(n / 2);
}
static int begin(const char *nonce, const char *operation) {
    uint8_t context[4 + 64 + 128];
    int nn = unhex(nonce, context + 2, 64);
    if (active || nn < 16) return -1;
    size_t at = 2 + (size_t)nn;
    int on = unhex(operation, context + at + 2, 128);
    if (on < 1) return -1;
    context[0] = 0; context[1] = nn;
    context[at] = 0; context[at + 1] = on;
    at += 2 + (size_t)on;
    if (zkae_status(zkae_ctrl(ZKAE_BEGIN, at))) return -1;
    for (size_t i = 0; i < at; i += 8) {
        uint64_t word = 0;
        for (size_t j = 0; j < 8; ++j)
            word = (word << 8) | (i + j < at ? context[i + j] : 0);
        if (zkae_status(zkae_ctrl(ZKAE_ABSORB, word))) return -1;
    }
    if (zkae_status(zkae_ctrl(ZKAE_SEAL, 0))) return -1;
    active = 1; draws = 0;
    return 0;
}
static void draw(unsigned count) {
    uint16_t samples[64];
    if (!active || count < 1 || count > 64 || draws + count > 64) {
        puts("ERR draw_state"); return;
    }
    for (unsigned i = 0; i < count; ++i) {
        uint64_t value = zkae_rnd(0xcafe0000ULL + draws++);
        if (((value >> 30) & 3) != 2) {
            active = 0;
            (void)zkae_ctrl(ZKAE_BEGIN, 0);
            puts("ERR entropy_status"); return;
        }
        samples[i] = value & 0xffff;
    }
    printf("SAMPLES");
    for (unsigned i = 0; i < count; ++i) printf(" %04x", samples[i]);
    puts("");
    memset(samples, 0, sizeof(samples));
}
static void capture(int source) {
    if (!source && (!active || !draws)) { puts("ERR no_transaction"); return; }
    uint64_t cap = zkae_ctrl(source ? ZKAE_CAPTURE_SOURCE : ZKAE_CAPTURE_TXN, 0);
    if (zkae_status(cap)) { puts("ERR capture_failed"); return; }
    if (!source) active = 0;
    uint64_t words[ZKAE_WORDS];
    uint64_t descriptor = zkae_info(0);
    int valid = ((descriptor >> 48) == 5)
        && (((descriptor >> 24) & 0xff) == ZKAE_EST_WORDS)
        && (((descriptor >> 16) & 0xff) == ZKAE_INFO_WORDS)
        && (((descriptor >> 8) & 0xff) == (source ? 2 : 1));
    if (valid) {
        for (unsigned i = 0; i < ZKAE_EST_WORDS; ++i) words[i] = zkae_est(i);
        for (unsigned i = 0; i < ZKAE_INFO_WORDS; ++i) words[ZKAE_EST_WORDS + i] = zkae_info(i);
        valid = words[6] == (cap & 0x0fffffffffffffffULL)
            && words[7] != 0 && words[24] != 0 && words[22] == descriptor
            && zkae_info(0) == descriptor;
    }
    /* Release BEFORE returning anything that the signing adapter may use. */
    if (zkae_status(zkae_ctrl(ZKAE_RELEASE, 0))) valid = 0;
    if (!valid) { puts("ERR invalid_capture"); return; }
    printf("BANK");
    for (unsigned i = 0; i < ZKAE_WORDS; ++i) printf("%s%016lx", i ? "" : " ", (unsigned long)words[i]);
    puts("");
}
int main(int argc, char **argv) {
    char line[520], cmd[20], a[260], b[260], extra[2];
    /* Spike's console also polls host stdin; never share it with the protocol. */
    if (argc != 2) return 2;
    FILE *input = fopen(argv[1], "r");
    if (!input) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("READY 1 5");
    while (fgets(line, sizeof(line), input)) {
        if (!strchr(line, '\n')) {
            int ch; while ((ch = fgetc(input)) != '\n' && ch != EOF) {}
            puts("ERR line_length"); continue;
        }
        int n = sscanf(line, "%19s %259s %259s %1s", cmd, a, b, extra);
        if (n == 3 && !strcmp(cmd, "BEGIN")) puts(begin(a, b) ? "ERR begin_state" : "OK");
        else if (n == 2 && !strcmp(cmd, "DRAW")) {
            char *end; unsigned long count = strtoul(a, &end, 10);
            if (*end || count < 1 || count > 64) puts("ERR draw_length");
            else draw((unsigned)count);
        } else if (n == 1 && !strcmp(cmd, "CAPTURE")) capture(0);
        else if (n == 1 && !strcmp(cmd, "SOURCE")) capture(1);
        else if (n == 1 && !strcmp(cmd, "ABORT")) {
            active = 0; draws = 0;
            puts(zkae_status(zkae_ctrl(ZKAE_BEGIN, 0)) ? "ERR abort_failed" : "OK");
        } else if (n == 1 && !strcmp(cmd, "QUIT")) return 0;
        else puts("ERR command");
    }
    return 0;
}
