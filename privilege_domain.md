# ZKee privilege and domain-selection profile

This profile fixes who may operate each class of ZKee state. It introduces no
guest-visible domain selector and no accumulator save/restore interface.

## Effective domain

Every hart executing ZKee has an **effective ZKee domain** selected by hardware
or by a measured TEE/security manager as part of isolated-context entry. The
selector is not an operand, CSR or memory location writable by the guest,
ordinary supervisor software or an untrusted hypervisor.

An implementation without confidential virtualization may permanently select
domain zero and accept fail-closed interference as denial of service. A profile
claiming mutually isolated guests must provide a distinct hardware accumulator
slot for every concurrently live isolated domain. Exhaustion fails allocation;
it must never silently fall back to a shared accumulator.

| Operation | Ordinary consumer in current domain | Platform-attestation/TEE TCB |
|---|---:|---:|
| `TXN_BEGIN`, `CTX_ABSORB`, `TXN_SEAL` | yes | yes |
| `zkae.rnd` | yes, subject to existing entropy-access policy | yes |
| `CAPTURE_TXN`, read and release own transaction capture | yes | yes |
| `CAPTURE_SOURCE`, read and release source capture | no | yes |
| Allocate, enter, destroy or reassign a domain | no | yes |
| Read, write, save or restore accumulator contents | no | no |

Source capture is TCB-only because it closes and resets the live continuous
interval. Allowing an arbitrary guest to invoke it would permit checkpoint
fragmentation and suppression. Transaction operations remain usable by an
ordinary consumer because they affect only its hardware-selected domain.

## Domain lifecycle

The trusted manager allocates an opaque `(slot, generation)` capability and
binds it to one attested execution identity. Context entry atomically installs
that capability before any guest instruction executes; context exit removes
guest access before another domain is selected. The untrusted scheduler may
request entry but cannot choose or modify the installed slot or generation.

Destruction erases accumulator, absorbed context, interval and captured
transaction state before incrementing the generation. Reassignment is not
complete until that erase and increment are durable. Stale handles fail closed.
Counter exhaustion prevents reassignment and requires trusted recovery.

The domain identifier carried in evidence is an opaque attestation handle, not
an ASID, VMID, process ID or stable cross-boot guest identifier. The platform
attester binds `(boot_id, domain, domain_generation)` to the confidential-domain
or workload identity in the signed claims. This prevents host-controlled
identifiers from becoming security principals and avoids unnecessary stable
linkability.

## RISC-V and CoVE placement

ZKee does not define a new privilege mode or expose a new guest-writable CSR.
Existing platform entropy-access policy still controls whether a privilege mode
may execute the consumer instructions. On a CoVE platform, allocation,
selection, destruction and source checkpointing belong in the TEE Security
Manager or equivalent measured component, while the untrusted host remains only
the scheduler and request forwarder. The precise ABI is a platform-profile
matter, not part of the four scalar instructions.

Nested virtualization receives isolated transaction evidence only when the TCB
allocates a distinct opaque domain for the nested confidential workload and
binds it to that workload's attested identity. Otherwise the request fails or
is explicitly reported as shared, and no isolation claim is made.
