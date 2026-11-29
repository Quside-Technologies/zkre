"""RATS Verifier and in-process Relying Party for the private lab profile."""
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from nacl.public import SealedBox
from nacl.signing import VerifyKey

from bank import Bank, binding, context, ClaimHistory
from wire import PROFILE, decode, encode, verify


@dataclass(frozen=True)
class Request:
    nonce: bytes
    subject: bytes
    operation: bytes
    lifecycle: int
    deadline: float


@dataclass(frozen=True)
class Result:
    accepted: bool
    reason: str
    public_key: bytes | None = None
    declaration: dict | None = None


class Verifier:
    def __init__(self, root_public, references, *, clock=time.monotonic,
                 require_eligibility=None, max_reseed_distance=None, checkpoint_timeout=None,
                 policy_path=None, endorsements=None):
        self.root, self.refs, self.clock = root_public, dict(references), clock
        # Loaded by the deployment owner, never selected by incoming evidence.
        self.policy = json.loads(Path(policy_path or Path(__file__).with_name("policy.json")).read_text())
        self.require_eligibility = self.policy["require_eligibility"] if require_eligibility is None else require_eligibility
        self.max_reseed_distance = self.policy["max_reseed_distance"] if max_reseed_distance is None else max_reseed_distance
        self.checkpoint_timeout = self.policy["checkpoint_timeout_seconds"] if checkpoint_timeout is None else checkpoint_timeout
        if not 0 <= self.require_eligibility <= 65535 or self.max_reseed_distance < 0 or self.checkpoint_timeout <= 0:
            raise ValueError("invalid deployment policy")
        self.claim_history = ClaimHistory()
        self.endorsements = dict(endorsements or {})
        self.pending = {}
        self.high_water = None
        self.source_mark = None
        self.domain_marks = {}
        self.last_source_time = None
        self.last_source_healthy = False

    def issue(self, subject=b"tvm/alice", operation=b"keygen/tls", lifecycle=1, ttl=30):
        if lifecycle not in (1, 2) or ttl <= 0:
            raise ValueError("invalid request")
        if lifecycle == 2 and (subject != b"platform/source" or operation != b"source/checkpoint"):
            raise ValueError("source request identity")
        nonce = secrets.token_bytes(32)
        context(nonce, operation)
        request = Request(nonce, subject, operation, lifecycle, self.clock() + ttl)
        self.pending[nonce] = request
        return request

    def _claims(self, raw):
        bundle = decode(raw)
        if not isinstance(bundle, dict) or set(bundle) != {"platform", "tsm", "workload"}:
            raise ValueError("invalid evidence envelope")
        p = verify(bundle["platform"], self.root)
        if set(p) != {"profile", "layer", "measurement", "key"} or p["layer"] != "platform" or p["measurement"] != self.refs["platform"]:
            raise ValueError("platform reference measurement mismatch")
        t = verify(bundle["tsm"], p["key"])
        if set(t) != {"profile", "layer", "measurement", "key", "parent"} or t["layer"] != "tsm" or t["measurement"] != self.refs["tsm"] or t["parent"] != hashlib.sha256(bundle["platform"]).digest():
            raise ValueError("TSM reference/parent mismatch")
        c = verify(bundle["workload"], t["key"])
        if c.get("layer") != "workload" or c.get("measurement") != self.refs["workload"] or c.get("parent") != hashlib.sha256(bundle["tsm"]).digest():
            raise ValueError("workload reference/parent mismatch")
        return c

    def verify(self, raw, request):
        try:
            return self._verify(raw, request)
        except Exception as exc:
            # Malformed network evidence must fail closed, including CBOR/types.
            return Result(False, f"invalid evidence: {type(exc).__name__}: {exc}")

    def _verify(self, raw, request):
        if self.pending.get(request.nonce) != request:
            return Result(False, "unknown or consumed challenge (replay)")
        if self.clock() > request.deadline:
            self.pending.pop(request.nonce)
            return Result(False, "challenge expired")
        c = self._claims(raw)
        if c["nonce"] != request.nonce or c["operation"] != request.operation or c["subject"] != request.subject:
            return Result(False, "nonce/operation/subject mismatch")
        bank = Bank.parse(c["bank"])
        if bank.lifecycle != request.lifecycle:
            return Result(False, "capture lifecycle mismatch")
        required = {"profile", "layer", "parent", "measurement", "nonce", "operation", "subject", "context", "bank", "mode"}
        public = None
        if bank.lifecycle == 1:
            if c["context"] != hashlib.sha256(context(request.nonce, request.operation)).digest():
                return Result(False, "transaction context mismatch")
            if c["mode"] == "transcript":
                required.add("samples")
                samples = c["samples"]
                if not isinstance(samples, list) or len(samples) != bank.samples or len(samples) > 64 or binding(samples, request.nonce, request.operation, bank.domain, bank.domain_generation) != bank.digest:
                    return Result(False, "remote sample binding mismatch")
            elif c["mode"] == "local-keygen":
                required.update({"local_binding_checked", "public_key", "proof"})
                if c["local_binding_checked"] is not True or bank.samples < 32:
                    return Result(False, "missing measured consumer binding check")
                public = c["public_key"]
                VerifyKey(public).verify(encode([PROFILE, request.nonce, request.operation, request.subject, public]), c["proof"])
            else:
                return Result(False, "unknown transaction binding mode")
        elif c["mode"] != "source" or c["context"] != b"":
            return Result(False, "source carries transaction context")
        if set(c) != required: return Result(False, "unknown/missing claims")
        mark = (bank.boot, bank.capture)
        if self.high_water is not None and mark <= self.high_water:
            return Result(False, "capture replay or boot rollback")
        self.claim_history.observe(self.root, bank)
        if bank.lifecycle == 1:
            previous = self.domain_marks.get((bank.boot, bank.domain))
            if previous and (bank.domain_generation < previous[0] or
                             (bank.domain_generation == previous[0] and request.subject != previous[1])):
                return Result(False, "domain reuse without generation advance")
            self.domain_marks[(bank.boot, bank.domain)] = (bank.domain_generation, request.subject)
        gap = False
        if bank.lifecycle == 2:
            old = self.source_mark
            gap = bank.checkpoint != (old[1] + 1 if old and old[0] == bank.boot else 1)
            self.source_mark = (bank.boot, bank.checkpoint)
            self.last_source_time = self.clock()
        # Authenticated valid observations advance history even if health policy
        # rejects them, so a failing checkpoint cannot disappear during recovery.
        self.high_water = mark
        self.pending.pop(request.nonce)
        failure = bank.policy_failure(require_eligibility=self.require_eligibility,
                                      max_reseed_distance=self.max_reseed_distance)
        if (bank.topology not in self.policy["allowed_topologies"] or
                bank.words[23] >> 32 not in self.policy["source_profiles"] or
                bank.words[23] & 0xffffffff not in self.policy["source_configurations"]):
            failure = "reported source profile/configuration outside deployment policy"
        if gap: failure = "continuous checkpoint gap"
        if bank.lifecycle == 2: self.last_source_healthy = failure is None
        return Result(failure is None, failure or "evidence accepted", public if failure is None else None, bank.declaration(self.endorsements))

    def source_status(self):
        if self.last_source_time is None or self.clock() - self.last_source_time > self.checkpoint_timeout:
            return Result(False, "source checkpoint missing or overdue")
        if self.high_water and self.source_mark[0] != self.high_water[0]:
            return Result(False, "source checkpoint belongs to an earlier boot")
        return Result(self.last_source_healthy, "source healthy" if self.last_source_healthy else "source observation rejected")


def release_secret(result, secret):
    """Relying Party: result is received directly from trusted local Verifier.

    A distributed RP requires an authenticated, audience-bound result token.
    """
    if not result.accepted or result.public_key is None:
        raise PermissionError("secret release requires accepted key-bound evidence")
    return SealedBox(VerifyKey(result.public_key).to_curve25519_public_key()).encrypt(secret)
