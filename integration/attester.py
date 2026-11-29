"""Measured-TSM and DICE functional models around the real Spike ISA path.

The Python process and Spike transport are trusted for this laboratory only.
The sample-consuming keygen component runs here, NOT in a real isolated TVM.
Known test root, deterministic entropy, and simplified CDI derivation are
deliberate. Do not use any generated private key outside this demonstration.
"""
import hashlib
import hmac
from pathlib import Path

from nacl.signing import SigningKey

from bank import Bank, binding, context
from wire import PROFILE, encode, sign

HERE = Path(__file__).resolve().parent
LAB_UDS = hashlib.sha256(b"PUBLIC ZKAE LAB UDS - NEVER PRODUCTION").digest()


def digest(data): return hashlib.sha256(data).digest()


def measurements():
    def measure(names):
        return digest(encode([[n, (HERE / n).read_bytes()] for n in names]))
    return {
        "platform": measure(["build/libzkre_legacy.so", "build/baseline.json"]),
        "tsm": measure(["build/collector", "attester.py", "spike_backend.py", "wire.py", "bank.py"]),
        "workload": digest(b"LAB measured keygen/binding component v1\0" + (HERE / "attester.py").read_bytes()),
    }


class ModelDiceChain:
    def __init__(self, refs=None, uds=LAB_UDS):
        self.refs = refs or measurements()
        self.root = SigningKey(hmac.digest(uds, b"lab-root-key", "sha256"))
        platform_cdi = hmac.digest(uds, b"lab-platform-cdi" + self.refs["platform"], "sha256")
        tsm_cdi = hmac.digest(platform_cdi, b"lab-tsm-cdi" + self.refs["tsm"], "sha256")
        self.platform = SigningKey(hmac.digest(platform_cdi, b"lab-attestation-key", "sha256"))
        self.tsm = SigningKey(hmac.digest(tsm_cdi, b"lab-attestation-key", "sha256"))
        self.platform_token = sign({"profile": PROFILE, "layer": "platform",
            "measurement": self.refs["platform"], "key": bytes(self.platform.verify_key)}, self.root)
        self.tsm_token = sign({"profile": PROFILE, "layer": "tsm",
            "measurement": self.refs["tsm"], "key": bytes(self.tsm.verify_key),
            "parent": digest(self.platform_token)}, self.platform)

    @property
    def root_public(self): return bytes(self.root.verify_key)

    def evidence(self, claims):
        leaf = dict(claims, profile=PROFILE, layer="workload",
                    parent=digest(self.tsm_token), measurement=self.refs["workload"])
        return encode({"platform": self.platform_token, "tsm": self.tsm_token,
                       "workload": sign(leaf, self.tsm)})


class ModelTSM:
    def __init__(self, backend, chain, subject=b"tvm/alice"):
        if not isinstance(subject, bytes) or not 1 <= len(subject) <= 128:
            raise ValueError("invalid provisioned subject")
        self.backend, self.chain, self.subject = backend, chain, subject
        self.active = None
        self.samples = []

    def begin(self, nonce, operation):
        canonical = context(nonce, operation)
        if self.active is not None: raise ValueError("transaction busy")
        if self.backend.command(f"BEGIN {nonce.hex()} {operation.hex()}") != "OK":
            raise ValueError("begin failed")
        self.active = (nonce, operation, digest(canonical))
        self.samples = []

    def consume(self, count=32):
        if self.active is None or type(count) is not int or not 1 <= count <= 64:
            raise ValueError("invalid consume state")
        response = self.backend.command(f"DRAW {count}")
        parts = response.split()
        if parts[0] != "SAMPLES" or len(parts) != count + 1:
            self.abort(); raise ValueError("bad sample response")
        samples = [int(s, 16) for s in parts[1:]]
        if any(not 0 <= s <= 65535 for s in samples):
            self.abort(); raise ValueError("sample width")
        self.samples.extend(samples)

    def _capture(self, source=False):
        response = self.backend.command("SOURCE" if source else "CAPTURE")
        if not response.startswith("BANK "): raise ValueError("capture response")
        bank = Bank.parse(bytes.fromhex(response[5:]))
        if bank.lifecycle != (2 if source else 1) or bank.boot != self.backend.boot:
            raise ValueError("lifecycle/epoch mismatch")
        if not source and (bank.domain, bank.domain_generation) != (self.backend.domain, self.backend.generation):
            raise ValueError("subject-to-domain association mismatch")
        return bank

    def finish(self, nonce, *, mode="transcript"):
        try:
            if self.active is None or nonce != self.active[0]:
                raise ValueError("challenge continuity mismatch")
            if mode not in ("transcript", "local-keygen"):
                raise ValueError("unknown binding mode")
            original, operation, commitment = self.active
            bank = self._capture()
            expected = binding(self.samples, original, operation, bank.domain, bank.domain_generation)
            if bank.samples != len(self.samples) or not hmac.compare_digest(expected, bank.digest):
                raise ValueError("local consumer binding mismatch")
            claim = {"nonce": nonce, "operation": operation, "subject": self.subject,
                     "context": commitment, "bank": bank.raw, "mode": mode}
            private_key = None
            if mode == "transcript":
                claim["samples"] = list(self.samples)
            else:
                if len(self.samples) < 32: raise ValueError("keygen requires 32 test samples")
                # Measured local consumer in this lab. Never transmitted in evidence.
                seed = digest(b"LAB-KEYGEN-v1\0" + b"".join(s.to_bytes(2, "big") for s in self.samples))
                private_key = SigningKey(seed)
                public = bytes(private_key.verify_key)
                claim.update(local_binding_checked=True, public_key=public,
                    proof=private_key.sign(encode([PROFILE, nonce, operation, self.subject, public])).signature)
            return self.chain.evidence(claim), private_key
        finally:
            # At this point any successful capture has already been released in C.
            # Python cannot promise physical zeroization; a deployed consumer must.
            self.abort()

    def checkpoint(self, nonce):
        context(nonce, b"source/checkpoint")
        bank = self._capture(source=True)
        return self.chain.evidence({"nonce": nonce, "operation": b"source/checkpoint",
            "subject": b"platform/source", "context": b"", "bank": bank.raw, "mode": "source"})

    def abort(self):
        self.active = None
        self.samples.clear()
        if self.backend.command("ABORT") != "OK": raise ValueError("abort failed")
