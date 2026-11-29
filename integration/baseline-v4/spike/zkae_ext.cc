// Zkae reviewed architecture profile as a Spike custom extension.
// Four R-type instructions, no keys, signatures, or memory access.

#include <riscv/disasm.h>
#include <riscv/extension.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

constexpr uint32_t OPCODE_CUSTOM0 = 0x0B;
constexpr uint32_t F3_RND = 0x0, F3_EST = 0x1, F3_INFO = 0x2, F3_CTRL = 0x3;
constexpr uint32_t ZKAE_FUNCT7 = 0x00;
constexpr insn_bits_t ZKAE_MASK = 0xfe00707f;
constexpr insn_bits_t ZKAE_RS2_ZERO_MASK = 0xfff0707f;
constexpr reg_t OPST_BIST = 0, OPST_ES16 = 2, OPST_DEAD = 3;

enum ctrl_op : uint64_t {
  CTRL_TXN_BEGIN = 0, CTRL_CTX_ABSORB = 1, CTRL_TXN_SEAL = 2,
  CTRL_CAPTURE_TXN = 3, CTRL_CAPTURE_SOURCE = 4, CTRL_CAPTURE_RELEASE = 5,
};
enum ctrl_status : uint64_t {
  CTRL_OK = 0, CTRL_BAD_STATE = 1, CTRL_BAD_LENGTH = 2,
  CTRL_NO_CAPTURE = 3, CTRL_COUNTER_EXHAUSTED = 4, CTRL_CAPTURE_BUSY = 5,
};
enum capture_kind : uint8_t {
  CAPTURE_NONE = 0, CAPTURE_TRANSACTION = 1, CAPTURE_SOURCE = 2,
};

// Format v4 adds EST[18] RESEED_STATE, the seed snapshot EST[19..21] and
// INFO[4] ASSURANCE to the v3 bank.
constexpr size_t EST_INDICES = 22, INFO_INDICES = 5, EVIDENCE_WORDS = 27;
constexpr size_t ACC_LEN = 16;
constexpr uint16_t EVIDENCE_FORMAT_VERSION = 0x0004;
constexpr uint16_t IMPL_VERSION = 0x0200;
constexpr uint16_t HEALTH_OK = 0x0000;
constexpr uint16_t HEALTH_RCT_FAIL = 0x0001;
constexpr uint16_t HEALTH_APT_FAIL = 0x0002;
constexpr uint8_t SOURCE_TYPE_RO_TRNG = 1;
constexpr uint64_t MAX_CAPTURE_GENERATION = 0x0fff'ffff'ffff'ffffULL;
constexpr uint32_t MAX_U32 = 0xffff'ffffu;

// Entropy-subsystem topology. Only a DRBG tap separates the interval the
// EST words measure from the interval the delivered bits come from.
constexpr uint8_t TOPOLOGY_ES_CONDITIONED = 2;
constexpr uint8_t TOPOLOGY_RBG_DRBG_TAP = 4;
// Minimum-bar claims: tuned online tests, total-failure test, local
// monitoring, calibrated h_min. Reported, never verified by the extension.
constexpr uint16_t ELIGIBILITY_FLOOR = 0x000f;

constexpr char TXN_INIT_TAG[] = "ZKAE-TXN-v1";
constexpr char SAMPLE_TAG[] = "ZKAE-SAMPLE-v1";
// Modelling-only. The DRBG of a topology-4 subsystem is not part of the Zkae
// interface; it exists here so that "delivery is DRBG expansion" is a
// statement about the data path rather than a label on the evidence.
constexpr char DRBG_SEED_TAG[] = "MODEL-DRBG-SEED-v1";
constexpr char DRBG_EXPAND_TAG[] = "MODEL-DRBG-EXPAND-v1";
constexpr char DEV_SEED[] = "example-es-instance-0001";
constexpr char SWAP_SEED[] = "substituted-trng-ip-block";
constexpr char TROJAN_KEY[] = "adversary-master-key";

void put_be16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
void put_be32(uint8_t *p, uint32_t v)
{
  for (int i = 0; i < 4; ++i) p[i] = (v >> (24 - 8 * i)) & 0xff;
}
void put_be64(uint8_t *p, uint64_t v)
{
  for (int i = 0; i < 8; ++i) p[i] = (v >> (56 - 8 * i)) & 0xff;
}
uint64_t load_be64(const uint8_t *p)
{
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
  return v;
}
bool env_flag(const char *name)
{
  const char *v = getenv(name);
  return v != nullptr && *v != '\0' && strcmp(v, "0") != 0;
}
uint64_t env_u64(const char *name, uint64_t fallback)
{
  const char *v = getenv(name);
  if (v == nullptr || *v == '\0') return fallback;
  char *end = nullptr;
  unsigned long long parsed = strtoull(v, &end, 0);
  return end != nullptr && *end == '\0' ? (uint64_t)parsed : fallback;
}
reg_t control_result(ctrl_status status, uint64_t generation = 0)
{
  return ((reg_t)status << 60) | (generation & MAX_CAPTURE_GENERATION);
}

struct report_t {
  uint16_t h_min = 0xf0, confidence = 0xfd, health = HEALTH_OK, alarms = 0;
  int16_t temp_q8_8 = 42 * 256;
  uint16_t vdd_mv = 1800;
  int16_t osc_ppm = 12;
  uint32_t profile = 0x51d50001u, config = 0xa71c3f02u;
  uint8_t source_type = SOURCE_TYPE_RO_TRNG;
  uint8_t topology = TOPOLOGY_ES_CONDITIONED;
  uint16_t eligibility = ELIGIBILITY_FLOOR;
  uint8_t cert_scheme = 0;
  uint32_t cert_reference = 0;
  bool operator==(const report_t &o) const
  {
    return h_min == o.h_min && confidence == o.confidence
        && health == o.health && alarms == o.alarms
        && temp_q8_8 == o.temp_q8_8 && vdd_mv == o.vdd_mv
        && osc_ppm == o.osc_ppm && profile == o.profile
        && config == o.config && source_type == o.source_type
        && topology == o.topology && eligibility == o.eligibility
        && cert_scheme == o.cert_scheme
        && cert_reference == o.cert_reference;
  }
};

struct interval_t {
  uint64_t samples = 0;
  uint16_t sticky_health = HEALTH_OK, alarm_total = 0;
  uint16_t worst_h_min = 0xffff, worst_confidence = 0xffff;
  int16_t min_temp = 0x7fff, max_temp = (int16_t)0x8000;
  uint16_t min_vdd = 0xffff, max_vdd = 0;
  int16_t min_osc = 0x7fff, max_osc = (int16_t)0x8000;
  uint32_t config_changes = 0, last_config = 0;
  bool have_config = false;
  void observe(const report_t &r, bool delivered)
  {
    if (delivered) ++samples;
    sticky_health |= r.health;
    alarm_total = std::max(alarm_total, r.alarms);
    worst_h_min = std::min(worst_h_min, r.h_min);
    worst_confidence = std::min(worst_confidence, r.confidence);
    min_temp = std::min(min_temp, r.temp_q8_8);
    max_temp = std::max(max_temp, r.temp_q8_8);
    min_vdd = std::min(min_vdd, r.vdd_mv);
    max_vdd = std::max(max_vdd, r.vdd_mv);
    min_osc = std::min(min_osc, r.osc_ppm);
    max_osc = std::max(max_osc, r.osc_ppm);
    if (have_config && last_config != r.config) ++config_changes;
    last_config = r.config;
    have_config = true;
  }
};

struct domain_t {
  uint32_t generation = 1;
  std::array<uint8_t, ACC_LEN> accumulator{};
  size_t context_expected = 0;
  std::vector<uint8_t> context;
  bool sealed = false, active = false;
  uint64_t first_freshness = 0, last_freshness = 0;
  interval_t interval;
  void begin(size_t expected)
  {
    accumulator.fill(0);
    context_expected = expected;
    context.clear();
    sealed = active = false;
    first_freshness = last_freshness = 0;
    interval = interval_t{};
  }
};

class zkae_t : public extension_t
{
 public:
  zkae_t();
  std::vector<insn_desc_t> get_instructions(const processor_t &) override;
  std::vector<disasm_insn_t *> get_disasms(const processor_t * = nullptr) override;
  const char *name() const override { return "zkae"; }
  void reset(processor_t &) override { hard_reset(); }
  reg_t rnd(reg_t flags, reg_t context);
  reg_t est(reg_t index) const;
  reg_t info(reg_t index) const;
  reg_t ctrl(reg_t operation, reg_t operand);

 private:
  void hard_reset();
  bool injection_active() const;
  report_t report() const;
  void deliver(uint8_t out[ACC_LEN]);
  bool observe(const report_t &r, bool delivered, bool transaction);
  reg_t capture(capture_kind kind);
  void initialise_binding();
  void fold_sample(uint64_t context, uint16_t sample);
  static std::array<uint64_t, 4> summary_words(const interval_t &summary);

  uint64_t draw_ = 0, freshness_ = 0, source_samples_ = 0;
  uint64_t capture_generation_ = 0, measurement_generation_ = 0;
  uint64_t checkpoint_sequence_ = 0, boot_id_ = 1;
  // Reseed state, reported only where zkae.rnd delivers DRBG expansion.
  bool expands_ = false;
  uint64_t reseed_interval_ = 0;
  uint32_t reseed_generation_ = 0, samples_since_reseed_ = 0;
  // The modelled DRBG, and the source report frozen when it was seeded.
  std::array<uint8_t, crypto_hash_sha256_BYTES> drbg_{};
  report_t seed_report_;
  uint64_t seed_measurement_generation_ = 0;
  void draw_seed();
  uint32_t domain_id_ = 0;
  domain_t domain_;
  interval_t continuous_;
  report_t last_report_;
  bool have_last_report_ = false;
  std::array<uint64_t, EVIDENCE_WORDS> captured_{};
  bool have_capture_ = false;
  bool inject_ = false, trojan_ = false, lie_ = false, swap_ = false;
  uint64_t recover_after_ = 0;
  uint8_t topology_ = TOPOLOGY_ES_CONDITIONED;
  uint16_t eligibility_ = ELIGIBILITY_FLOOR;
  uint8_t cert_scheme_ = 0;
  uint32_t cert_reference_ = 0;
};

zkae_t::zkae_t()
{
  if (sodium_init() < 0) fprintf(stderr, "zkae: libsodium init failed\n");
  inject_ = env_flag("ZKAE_INJECT");
  trojan_ = env_flag("ZKAE_TROJAN");
  lie_ = env_flag("ZKAE_LIE");
  swap_ = env_flag("ZKAE_SWAP");
  recover_after_ = env_u64("ZKAE_RECOVER_AFTER", 0);
  boot_id_ = env_u64("ZKAE_BOOT_ID", 1);
  domain_id_ = (uint32_t)env_u64("ZKAE_DOMAIN_ID", 0);
  domain_.generation = (uint32_t)env_u64("ZKAE_DOMAIN_GENERATION", 1);
  topology_ = (uint8_t)env_u64("ZKAE_TOPOLOGY", TOPOLOGY_ES_CONDITIONED);
  eligibility_ = (uint16_t)env_u64("ZKAE_ELIGIBILITY", ELIGIBILITY_FLOOR);
  cert_scheme_ = (uint8_t)env_u64("ZKAE_CERT_SCHEME", 0);
  cert_reference_ = (uint32_t)env_u64("ZKAE_CERT_REF", 0);
  reseed_interval_ = env_u64("ZKAE_RESEED_INTERVAL", 0);
  expands_ = topology_ == TOPOLOGY_RBG_DRBG_TAP;
  reseed_generation_ = expands_ ? 1 : 0;
  if (boot_id_ == 0) boot_id_ = 1;
}

// Seed the modelled DRBG from the physical source, freezing the source
// report taken at that instant. That report is the only measurement that
// describes the entropy the delivered bits are derived from; a reading taken
// later at capture describes a source the output does not come from.
//
// The draw is observed but not counted as delivered: a seed never reaches
// software, while the state it was taken under does belong in the interval.
void zkae_t::draw_seed()
{
  report_t r = report();
  observe(r, false, false);
  uint8_t block[ACC_LEN];
  deliver(block);
  crypto_hash_sha256_state st;
  crypto_hash_sha256_init(&st);
  crypto_hash_sha256_update(&st, (const uint8_t *)DRBG_SEED_TAG,
                            sizeof(DRBG_SEED_TAG));
  crypto_hash_sha256_update(&st, block, ACC_LEN);
  crypto_hash_sha256_final(&st, drbg_.data());
  seed_report_ = r;
  seed_measurement_generation_ = measurement_generation_;
  samples_since_reseed_ = 0;
}

void zkae_t::hard_reset()
{
  draw_ = freshness_ = source_samples_ = 0;
  capture_generation_ = measurement_generation_ = checkpoint_sequence_ = 0;
  reseed_generation_ = expands_ ? 1 : 0;
  samples_since_reseed_ = 0;
  seed_measurement_generation_ = 0;
  domain_.begin(0);
  continuous_ = interval_t{};
  have_last_report_ = have_capture_ = false;
  captured_.fill(0);
  // Seed after the interval state is clear, so the observation taken with
  // the seed lands in the interval the evidence will report.
  if (expands_) draw_seed();
}

bool zkae_t::injection_active() const
{
  return inject_ && (recover_after_ == 0 || draw_ < recover_after_);
}

report_t zkae_t::report() const
{
  report_t r;
  r.topology = topology_;
  r.eligibility = eligibility_;
  r.cert_scheme = cert_scheme_;
  r.cert_reference = cert_reference_;
  if (injection_active() && !lie_) {
    r.h_min = 0x18;
    r.confidence = 0x80;
    r.health = HEALTH_RCT_FAIL | HEALTH_APT_FAIL;
    r.alarms = 7;
    r.osc_ppm = 24000;
  }
  return r;
}

void zkae_t::deliver(uint8_t out[ACC_LEN])
{
  const bool injected = injection_active();
  ++draw_;
  uint8_t be[8];
  put_be64(be, draw_);
  if (trojan_) {
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, (const unsigned char *)TROJAN_KEY,
                                strlen(TROJAN_KEY));
    crypto_auth_hmacsha256_update(&st, be, sizeof(be));
    unsigned char mac[crypto_auth_hmacsha256_BYTES];
    crypto_auth_hmacsha256_final(&st, mac);
    memcpy(out, mac, ACC_LEN);
  } else if (injected) {
    memset(out, (int)((draw_ * 0x11) & 0xff), ACC_LEN);
  } else {
    const char *seed = swap_ ? SWAP_SEED : DEV_SEED;
    unsigned char h[crypto_hash_sha512_BYTES];
    crypto_hash_sha512_state st;
    crypto_hash_sha512_init(&st);
    crypto_hash_sha512_update(&st, (const unsigned char *)seed, strlen(seed));
    crypto_hash_sha512_update(&st, be, sizeof(be));
    crypto_hash_sha512_final(&st, h);
    memcpy(out, h, ACC_LEN);
  }
}

bool zkae_t::observe(const report_t &r, bool delivered, bool transaction)
{
  if (!have_last_report_ || !(r == last_report_)) {
    if (measurement_generation_ == std::numeric_limits<uint64_t>::max())
      return false;
    ++measurement_generation_;
    last_report_ = r;
    have_last_report_ = true;
  }
  continuous_.observe(r, delivered);
  if (transaction) domain_.interval.observe(r, delivered);
  return true;
}

void zkae_t::initialise_binding()
{
  uint8_t domain_be[4], generation_be[8];
  put_be32(domain_be, domain_id_);
  put_be64(generation_be, domain_.generation);
  crypto_hash_sha256_state st;
  crypto_hash_sha256_init(&st);
  crypto_hash_sha256_update(&st, (const uint8_t *)TXN_INIT_TAG, sizeof(TXN_INIT_TAG));
  crypto_hash_sha256_update(&st, domain_be, sizeof(domain_be));
  crypto_hash_sha256_update(&st, generation_be, sizeof(generation_be));
  if (!domain_.context.empty())
    crypto_hash_sha256_update(&st, domain_.context.data(), domain_.context.size());
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256_final(&st, digest);
  memcpy(domain_.accumulator.data(), digest, ACC_LEN);
}

void zkae_t::fold_sample(uint64_t context, uint16_t sample)
{
  uint8_t context_be[8], sample_be[2];
  put_be64(context_be, context);
  put_be16(sample_be, sample);
  crypto_hash_sha256_state st;
  crypto_hash_sha256_init(&st);
  crypto_hash_sha256_update(&st, (const uint8_t *)SAMPLE_TAG, sizeof(SAMPLE_TAG));
  crypto_hash_sha256_update(&st, domain_.accumulator.data(), ACC_LEN);
  crypto_hash_sha256_update(&st, context_be, sizeof(context_be));
  crypto_hash_sha256_update(&st, sample_be, sizeof(sample_be));
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256_final(&st, digest);
  memcpy(domain_.accumulator.data(), digest, ACC_LEN);
}

reg_t zkae_t::rnd(reg_t, reg_t context)
{
  if (!domain_.active || !domain_.sealed) return OPST_BIST << 30;
  // A reseed distance that can no longer be reported would leave a relying
  // party guessing how far these bits are from the measured source state.
  if (expands_ && samples_since_reseed_ == MAX_U32)
    return OPST_DEAD << 30;
  if (freshness_ == std::numeric_limits<uint64_t>::max()
      || source_samples_ == std::numeric_limits<uint64_t>::max())
    return OPST_DEAD << 30;
  if (expands_ && reseed_interval_ && samples_since_reseed_ >= reseed_interval_
      && reseed_generation_ < MAX_U32) {
    // Model an RBG with a finite reseed period: the DRBG draws fresh entropy
    // from the physical source once the interval is spent, and the snapshot
    // frozen with that seed replaces the previous one.
    ++reseed_generation_;
    draw_seed();
  }
  report_t r = report();
  uint8_t block[ACC_LEN];
  if (expands_) {
    // Delivery is DRBG expansion; the physical source is not on this path.
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, (const uint8_t *)DRBG_EXPAND_TAG,
                              sizeof(DRBG_EXPAND_TAG));
    crypto_hash_sha256_update(&st, drbg_.data(), drbg_.size());
    crypto_hash_sha256_final(&st, drbg_.data());
    memcpy(block, drbg_.data(), ACC_LEN);
  } else {
    deliver(block);
  }
  uint16_t sample = (uint16_t)((block[0] << 8) | block[1]);
  ++freshness_;
  ++source_samples_;
  if (expands_) ++samples_since_reseed_;
  if (domain_.first_freshness == 0) domain_.first_freshness = freshness_;
  domain_.last_freshness = freshness_;
  fold_sample((uint64_t)context, sample);
  if (!observe(r, true, true)) return OPST_DEAD << 30;
  return (OPST_ES16 << 30) | sample;
}

std::array<uint64_t, 4> zkae_t::summary_words(const interval_t &s)
{
  return {{s.samples,
    ((uint64_t)s.sticky_health << 48) | ((uint64_t)s.alarm_total << 32)
      | ((uint64_t)s.worst_h_min << 16) | s.worst_confidence,
    ((uint64_t)(uint16_t)s.min_temp << 48) | ((uint64_t)(uint16_t)s.max_temp << 32)
      | ((uint64_t)s.min_vdd << 16) | s.max_vdd,
    ((uint64_t)(uint16_t)s.min_osc << 48) | ((uint64_t)(uint16_t)s.max_osc << 32)
      | s.config_changes}};
}

reg_t zkae_t::capture(capture_kind kind)
{
  if (have_capture_) return control_result(CTRL_CAPTURE_BUSY);
  report_t r = report();
  if (capture_generation_ == MAX_CAPTURE_GENERATION
      || (kind == CAPTURE_SOURCE
          && checkpoint_sequence_ == std::numeric_limits<uint64_t>::max()))
    return control_result(CTRL_COUNTER_EXHAUSTED);
  if (!observe(r, false, kind == CAPTURE_TRANSACTION))
    return control_result(CTRL_COUNTER_EXHAUSTED);
  ++capture_generation_;
  if (kind == CAPTURE_SOURCE) ++checkpoint_sequence_;
  captured_.fill(0);

  captured_[0] = ((uint64_t)r.h_min << 48) | ((uint64_t)r.confidence << 32)
      | ((uint64_t)r.health << 16) | r.alarms;
  captured_[1] = ((uint64_t)(uint16_t)r.temp_q8_8 << 48)
      | ((uint64_t)r.vdd_mv << 32) | ((uint64_t)(uint16_t)r.osc_ppm << 16);
  if (kind == CAPTURE_TRANSACTION) {
    captured_[2] = load_be64(domain_.accumulator.data() + 8);
    captured_[3] = load_be64(domain_.accumulator.data());
    captured_[4] = domain_.first_freshness;
    captured_[5] = domain_.last_freshness;
  }
  captured_[6] = capture_generation_;
  captured_[7] = measurement_generation_;
  captured_[8] = checkpoint_sequence_;
  captured_[9] = source_samples_;
  auto txn = summary_words(kind == CAPTURE_TRANSACTION ? domain_.interval : interval_t{});
  auto cont = summary_words(continuous_);
  for (size_t i = 0; i < 4; ++i) captured_[10 + i] = txn[i];
  for (size_t i = 0; i < 4; ++i) captured_[14 + i] = cont[i];
  captured_[18] = ((uint64_t)reseed_generation_ << 32) | samples_since_reseed_;
  if (expands_) {
    const report_t &sd = seed_report_;
    captured_[19] = ((uint64_t)sd.h_min << 48) | ((uint64_t)sd.confidence << 32)
        | ((uint64_t)sd.health << 16) | sd.alarms;
    captured_[20] = ((uint64_t)(uint16_t)sd.temp_q8_8 << 48)
        | ((uint64_t)sd.vdd_mv << 32) | ((uint64_t)(uint16_t)sd.osc_ppm << 16);
    captured_[21] = seed_measurement_generation_;
  }
  captured_[22] = ((uint64_t)EVIDENCE_FORMAT_VERSION << 48)
      | ((uint64_t)IMPL_VERSION << 32) | ((uint64_t)EST_INDICES << 24)
      | ((uint64_t)INFO_INDICES << 16) | ((uint64_t)kind << 8)
      | (uint64_t)r.source_type;
  captured_[23] = ((uint64_t)r.profile << 32) | r.config;
  captured_[24] = boot_id_;
  captured_[25] = kind == CAPTURE_TRANSACTION
      ? ((uint64_t)domain_id_ << 32) | domain_.generation : 0;
  captured_[26] = ((uint64_t)r.topology << 56)
      | ((uint64_t)r.eligibility << 40) | ((uint64_t)r.cert_scheme << 32)
      | (uint64_t)r.cert_reference;
  have_capture_ = true;
  if (kind == CAPTURE_TRANSACTION) domain_.active = domain_.sealed = false;
  else continuous_ = interval_t{};
  return control_result(CTRL_OK, capture_generation_);
}

reg_t zkae_t::ctrl(reg_t operation, reg_t operand)
{
  switch ((uint64_t)operation) {
    case CTRL_TXN_BEGIN:
      if (operand > 0xffff) return control_result(CTRL_BAD_LENGTH);
      domain_.begin((size_t)operand);
      return control_result(CTRL_OK);
    case CTRL_CTX_ABSORB: {
      if (domain_.sealed || domain_.context.size() >= domain_.context_expected)
        return control_result(CTRL_BAD_STATE);
      uint8_t bytes[8];
      put_be64(bytes, (uint64_t)operand);
      size_t n = std::min<size_t>(8, domain_.context_expected - domain_.context.size());
      domain_.context.insert(domain_.context.end(), bytes, bytes + n);
      return control_result(CTRL_OK);
    }
    case CTRL_TXN_SEAL:
      if (domain_.sealed || domain_.context.size() != domain_.context_expected)
        return control_result(CTRL_BAD_LENGTH);
      initialise_binding();
      domain_.sealed = domain_.active = true;
      return control_result(CTRL_OK);
    case CTRL_CAPTURE_TXN:
      return (!domain_.active || domain_.interval.samples == 0)
          ? control_result(CTRL_BAD_STATE) : capture(CAPTURE_TRANSACTION);
    case CTRL_CAPTURE_SOURCE:
      return capture(CAPTURE_SOURCE);
    case CTRL_CAPTURE_RELEASE:
      if (!have_capture_) return control_result(CTRL_NO_CAPTURE);
      captured_.fill(0);
      have_capture_ = false;
      return control_result(CTRL_OK);
    default:
      return control_result(CTRL_BAD_STATE);
  }
}

reg_t zkae_t::est(reg_t index) const
{
  return have_capture_ && index < EST_INDICES ? captured_[(size_t)index] : 0;
}
reg_t zkae_t::info(reg_t index) const
{
  return have_capture_ && index < INFO_INDICES
      ? captured_[EST_INDICES + (size_t)index] : 0;
}

zkae_t *self(processor_t *p)
{
  return static_cast<zkae_t *>(p->get_extension("zkae"));
}
reg_t exec_rnd(processor_t *p, insn_t i, reg_t pc)
{
  auto *s = p->get_state();
  s->XPR.write(i.rd(), self(p)->rnd(s->XPR[i.rs1()], s->XPR[i.rs2()]));
  return pc + 4;
}
reg_t exec_est(processor_t *p, insn_t i, reg_t pc)
{
  auto *s = p->get_state(); s->XPR.write(i.rd(), self(p)->est(s->XPR[i.rs1()]));
  return pc + 4;
}
reg_t exec_info(processor_t *p, insn_t i, reg_t pc)
{
  auto *s = p->get_state(); s->XPR.write(i.rd(), self(p)->info(s->XPR[i.rs1()]));
  return pc + 4;
}
reg_t exec_ctrl(processor_t *p, insn_t i, reg_t pc)
{
  auto *s = p->get_state();
  s->XPR.write(i.rd(), self(p)->ctrl(s->XPR[i.rs1()], s->XPR[i.rs2()]));
  return pc + 4;
}
insn_desc_t describe(uint32_t f3, insn_func_t fn, bool rs2_must_be_zero = false)
{
  insn_bits_t match = ((insn_bits_t)ZKAE_FUNCT7 << 25) | (f3 << 12) | OPCODE_CUSTOM0;
  return insn_desc_t{match, rs2_must_be_zero ? ZKAE_RS2_ZERO_MASK : ZKAE_MASK,
                     fn, fn, fn, fn, fn, fn, fn, fn};
}
std::vector<insn_desc_t> zkae_t::get_instructions(const processor_t &)
{
  return {describe(F3_RND, exec_rnd), describe(F3_EST, exec_est, true),
          describe(F3_INFO, exec_info, true), describe(F3_CTRL, exec_ctrl)};
}

class xreg_arg_t : public arg_t {
 public:
  explicit xreg_arg_t(int w) : which(w) {}
  std::string to_string(insn_t i) const override
  { return which == 0 ? xpr_name[i.rd()] : which == 1 ? xpr_name[i.rs1()] : xpr_name[i.rs2()]; }
 private: int which;
};
const xreg_arg_t ARG_RD(0), ARG_RS1(1), ARG_RS2(2);
std::vector<disasm_insn_t *> zkae_t::get_disasms(const processor_t *)
{
  insn_bits_t b = ((insn_bits_t)ZKAE_FUNCT7 << 25) | OPCODE_CUSTOM0;
  return {
    new disasm_insn_t("zkae_rnd", b | (F3_RND << 12), ZKAE_MASK, {&ARG_RD,&ARG_RS1,&ARG_RS2}),
    new disasm_insn_t("zkae_est", b | (F3_EST << 12), ZKAE_RS2_ZERO_MASK, {&ARG_RD,&ARG_RS1}),
    new disasm_insn_t("zkae_info", b | (F3_INFO << 12), ZKAE_RS2_ZERO_MASK, {&ARG_RD,&ARG_RS1}),
    new disasm_insn_t("zkae_ctrl", b | (F3_CTRL << 12), ZKAE_MASK, {&ARG_RD,&ARG_RS1,&ARG_RS2}),
  };
}

}  // namespace
REGISTER_EXTENSION(zkae, []() { return new zkae_t; })
