# Trusted attestation collection interface

This profile defines the boundary between ZKee, a platform attestation service,
and an isolated workload such as a CoVE TVM. It is an abstract security
contract, not a proposed SBI function number or a change to DICE or CoVE.

## Request

An untrusted requester supplies only:

- a fresh relying-party nonce;
- the requested class, `transaction` or `source`; and
- for a transaction, the operation context absorbed before entropy is drawn.

The requester never supplies evidence bytes, a lifecycle label, a hardware
domain number, a domain generation, a capture generation, or the identity to
be attested. A source capture is restricted to the platform-attestation TCB.

## Trusted collection

The measured platform attestation service, a CoVE TSM or an equivalent trusted
manager performs one indivisible logical operation:

1. derive the attestation subject from the active measured execution context;
2. select the corresponding ZKee domain through the trusted context-entry path;
3. execute the requested capture operation;
4. read the advertised immutable bank directly from `zkae.est` and
   `zkae.info`;
5. validate its length, format, lifecycle and capture generation;
6. sign `evidence || nonce || uint16(subject_length) || subject`; and
7. release the capture bank even when collection or signing fails.

The subject is a stable attestation identifier for the measured TVM/workload,
not a guest-chosen name and not the reusable hardware slot number. Source
evidence uses a platform/source subject. The signed transaction evidence
therefore binds the hardware tuple `(boot_id, domain, domain_generation)` to
the TCB-derived attestation subject without exposing a software domain selector.

The signing key is a platform attestation key derived or protected by the
platform identity architecture. In a DICE deployment it may be derived through
the DICE layer hierarchy. ZKee neither owns that key nor claims that DICE itself
defines this runtime collection API.

## Failure rules

The service returns no signed evidence if capture is busy, the active subject
cannot be established, any advertised count or reserved field is invalid, the
lifecycle or generation changes, release fails, or signing fails. It never
falls back to signing a caller-owned buffer. Transaction capture is terminal;
retry begins a new transaction and absorbs the nonce and operation context
again.

## CoVE integration

For a TVM, the TSM is the natural owner of domain allocation, atomic domain
selection on TVM entry, and the subject-to-domain association. The concrete
transport may eventually be an SBI or attestation ABI, but this proposal does
not assign names or numbers to an evolving external interface. A non-CoVE TEE
can satisfy the same contract with an equivalently measured trusted manager.
