"""Executable privileged profile for ZKee domain selection.

The ISA instructions never carry a domain identifier. This module represents
the measured firmware/TEE-manager boundary that allocates opaque domains and
installs the effective domain on entry to an isolated execution context.
"""

from __future__ import annotations

from dataclasses import dataclass

from architecture_model import (
    CAPTURE_TRANSACTION,
    CTRL_BAD_STATE,
    CTRL_CAPTURE_SOURCE,
    CTRL_OK,
    ZkaeArchitectureDevice,
    ctrl_result,
)

CTRL_DENIED = 5


@dataclass(frozen=True)
class DomainHandle:
    """Trusted-manager capability; never exposed as a guest-writable selector."""

    slot: int
    generation: int
    owner: str


class PlatformDomainManager:
    """Minimal trusted domain allocator and instruction-dispatch profile."""

    def __init__(self, device: ZkaeArchitectureDevice, slots: int):
        if slots < 1:
            raise ValueError("at least one domain slot is required")
        self._device = device
        self._slots = slots
        self._allocated: dict[int, DomainHandle] = {}
        self._active: DomainHandle | None = None

    def allocate(self, owner: str) -> DomainHandle:
        """Trusted-manager operation, not a ZKee instruction."""
        if not owner:
            raise ValueError("domain owner identity is required")
        for slot in range(self._slots):
            if slot not in self._allocated:
                handle = DomainHandle(
                    slot, self._device.domain_generation_for(slot), owner)
                self._allocated[slot] = handle
                return handle
        raise RuntimeError("no isolated ZKee domain is available")

    def enter(self, handle: DomainHandle) -> None:
        """Atomically install the domain as part of trusted context entry."""
        if self._allocated.get(handle.slot) != handle:
            raise PermissionError("stale or foreign ZKee domain handle")
        self._device.enter_domain(handle.slot)
        if self._device.domain_generation != handle.generation:
            raise PermissionError("ZKee domain generation mismatch")
        self._active = handle

    def destroy(self, handle: DomainHandle) -> None:
        """Erase transaction state and invalidate every copy of the handle."""
        if self._allocated.get(handle.slot) != handle:
            raise PermissionError("stale or foreign ZKee domain handle")
        self._device.destroy_domain(handle.slot)
        del self._allocated[handle.slot]
        if self._active == handle:
            self._active = None

    def guest_ctrl(self, operation: int, operand: int = 0) -> int:
        """Instruction path available to the current non-TCB consumer."""
        if self._active is None:
            return ctrl_result(CTRL_BAD_STATE)
        if operation == CTRL_CAPTURE_SOURCE:
            return ctrl_result(CTRL_DENIED)
        return self._device.zkae_ctrl(operation, operand)

    def trusted_source_capture(self) -> int:
        """Platform-attestation TCB path for source-wide checkpointing."""
        return self._device.zkae_ctrl(CTRL_CAPTURE_SOURCE)

    @property
    def active_owner(self) -> str | None:
        return self._active.owner if self._active else None

    def attested_subject(self, lifecycle: int) -> bytes:
        """TCB-derived subject used by the platform signing service."""
        if lifecycle == CAPTURE_TRANSACTION:
            if self._active is None:
                raise PermissionError("no active attested execution domain")
            return self._active.owner.encode("utf-8")
        return b"platform-source"

    @staticmethod
    def status_is_ok(word: int) -> bool:
        return (word >> 60) == CTRL_OK
