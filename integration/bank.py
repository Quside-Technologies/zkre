"""Independent v4/v5 decoder and consumer binding; no signing or hardware access."""
import hashlib
import struct
from dataclasses import dataclass

EMPTY = (0, 0x00000000ffffffff, 0x7fff8000ffff0000, 0x7fff800000000000)


def context(nonce, operation):
    if not isinstance(nonce, bytes) or not 16 <= len(nonce) <= 64:
        raise ValueError("nonce length must be 16..64")
    if not isinstance(operation, bytes) or not 1 <= len(operation) <= 128:
        raise ValueError("operation length must be 1..128")
    return len(nonce).to_bytes(2, "big") + nonce + len(operation).to_bytes(2, "big") + operation


def binding(samples, nonce, operation, domain, generation):
    acc = hashlib.sha256(b"ZKAE-TXN-v1\0" + domain.to_bytes(4, "big")
                         + generation.to_bytes(8, "big") + context(nonce, operation)).digest()[:16]
    for i, sample in enumerate(samples):
        if type(sample) is not int or not 0 <= sample <= 65535:
            raise ValueError("invalid sample")
        acc = hashlib.sha256(b"ZKAE-SAMPLE-v1\0" + acc
                             + (0xcafe0000 + i).to_bytes(8, "big")
                             + sample.to_bytes(2, "big")).digest()[:16]
    return acc


@dataclass(frozen=True)
class Bank:
    raw: bytes
    words: tuple

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, bytes) or len(raw) not in (216, 224):
            raise ValueError("v4/v5 bank must be exactly 216/224 bytes")
        w = struct.unpack(f">{len(raw)//8}Q", raw)
        version, n_est, n_info = w[22] >> 48, (w[22] >> 24) & 255, (w[22] >> 16) & 255
        if (version, n_est, n_info, len(raw)) not in ((4, 22, 5, 216), (5, 22, 6, 224)):
            raise ValueError("unsupported descriptor/counts")
        if w[1] & 65535 or w[20] & 65535:
            raise ValueError("reserved field nonzero")
        bank = cls(raw, w)
        if not 0 < w[6] < 2**60 or not w[7] or not w[24]:
            raise ValueError("invalid provenance generation")
        if w[26] >> 56 not in range(5):
            raise ValueError("unknown topology")
        if bank.topology == 4:
            if not w[18] >> 32 or not 0 < w[21] <= w[7]:
                raise ValueError("missing/inconsistent reseed snapshot")
        elif any(w[18:22]):
            raise ValueError("reseed state on non-expanding topology")
        if bank.lifecycle == 1:
            if not bank.domain_generation or not w[10] or not 0 < w[4] <= w[5] <= w[9] or w[10] > w[5] - w[4] + 1:
                raise ValueError("invalid transaction range/domain")
        elif bank.lifecycle == 2:
            if any(w[2:6]) or w[25] or w[10:14] != EMPTY or not w[8]:
                raise ValueError("invalid source lifecycle")
        else:
            raise ValueError("unknown lifecycle")
        if w[14] > w[9]:
            raise ValueError("invalid source count")
        if version == 5:
            bank.validate_v5()
        return bank

    @property
    def info(self):
        # Descriptor is at the architectural EST count; INFO indexing thereafter
        # follows its advertised count, validated above before use.
        return self.words[(self.words[22] >> 24) & 255:]
    @property
    def version(self): return self.info[0] >> 48
    @property
    def entropy_claim(self): return self.info[5] if self.version == 5 else None
    @property
    def caps(self): return (self.entropy_claim >> 40) & 255 if self.version == 5 else None

    def validate_v5(self):
        w, claim, caps = self.words, self.entropy_claim, self.caps
        if caps & ~3 or (claim >> 16) & 0xffffff:
            raise ValueError("reserved entropy claim bits")
        if not caps & 1 and claim & 65535:
            raise ValueError("estimator_id without EST capability")
        if not caps & 1 and (w[0] >> 32 or w[19] >> 32):
            raise ValueError("S2: undeclared live estimator")
        if not caps & 2 and (w[1] or w[20]):
            raise ValueError("S2: undeclared live conditions")
        for count in (10, 14):
            # Source checkpoints observe live state even with zero deliveries.
            # Only the exact empty sentinel is exempt from capability gating.
            if w[count:count+4] == EMPTY:
                continue
            if not caps & 1 and w[count+1] & 0xffffffff:
                raise ValueError("S2: undeclared summary estimator")
            if not caps & 2 and (w[count+2] or w[count+3] >> 32):
                raise ValueError("S2: undeclared summary conditions")

    def declaration(self, endorsements=None):
        if self.version != 5:
            return {"format": self.version, "live_measurements": "unlabelled legacy", "endorsed": False}
        expected = (endorsements or {}).get(self.info[1] >> 32)
        return {"format": 5, "static_h_min_q8_8": self.entropy_claim >> 48,
                "caps": self.caps, "estimator_id": self.entropy_claim & 65535,
                "endorsed": expected == self.entropy_claim,
                "endorsement_status": "not provided" if expected is None else
                    "matched" if expected == self.entropy_claim else "mismatch"}

    @property
    def lifecycle(self): return (self.words[22] >> 8) & 255
    @property
    def boot(self): return self.words[24]
    @property
    def capture(self): return self.words[6]
    @property
    def checkpoint(self): return self.words[8]
    @property
    def domain(self): return self.words[25] >> 32
    @property
    def domain_generation(self): return self.words[25] & 0xffffffff
    @property
    def samples(self): return self.words[10]
    @property
    def digest(self): return self.words[3].to_bytes(8, "big") + self.words[2].to_bytes(8, "big")
    @property
    def topology(self): return self.words[26] >> 56

    def policy_failure(self, *, require_eligibility=0, max_reseed_distance=1024):
        # These are lab deployment policies, never ISA eligibility guarantees.
        health = (self.words[11 if self.lifecycle == 1 else 15] >> 48) & 65535
        if health or ((self.words[0] >> 16) & 65535):
            return "reported interval/source health failure"
        if self.topology == 4:
            if (self.words[19] >> 16) & 65535:
                return "seed was drawn while source reported failure"
            if self.words[18] & 0xffffffff > max_reseed_distance:
                return "reseed distance exceeds deployment policy"
            # v4 retains only the latest seed snapshot. It cannot justify
            # earlier output in a transaction spanning a reseed. In this
            # pinned single-source profile freshness == delivery sequence.
            if self.lifecycle == 1 and self.words[4] <= self.words[9] - (self.words[18] & 0xffffffff):
                return "transaction spans reseed; earlier seed snapshot unavailable"
        eligibility = (self.words[26] >> 40) & 65535
        if require_eligibility & ~eligibility:
            return "external eligibility policy not satisfied"
        return None


class ClaimHistory:
    """S1 history scoped by authenticated source identity and boot, not VM subject.

    Session-local storage; deployment must persist this alongside replay state.
    Call only after signature, challenge, subject and binding checks succeed.
    """
    def __init__(self):
        self.claims = {}

    def observe(self, identity, bank):
        if bank.version != 5:
            return
        key = (identity, bank.boot)
        previous = self.claims.get(key)
        if previous is not None and previous != bank.entropy_claim:
            raise ValueError("S1: entropy declaration changed within boot")
        self.claims[key] = bank.entropy_claim
