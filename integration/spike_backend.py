"""Owned Spike subprocess: trusted simulation transport to RV64 collector."""
import os
import selectors
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


class SpikeBackend:
    def __init__(self, *, boot=1, domain=7, generation=1, faults=None, timeout=15):
        self.boot, self.domain, self.generation = boot, domain, generation
        self.timeout = timeout
        if not 0 < boot < 2**64 or not 0 <= domain < 2**32 or not 0 < generation < 2**32:
            raise ValueError("invalid trusted domain or epoch")
        pk = os.environ.get("PK")
        if not pk:
            pk = shutil.which("pk")
        if not pk:
            candidates = list(Path("/opt/homebrew/opt/riscv-pk").glob("**/bin/pk"))
            if candidates: pk = str(candidates[0])
        if not pk or not Path(pk).is_file():
            raise RuntimeError("set PK to the installed RV64 proxy-kernel executable")
        # Ambient fault variables must not silently alter a demo run.
        env = {k: v for k, v in os.environ.items() if not k.startswith("ZKAE_")}
        allowed = {"ZKAE_INJECT", "ZKAE_RECOVER_AFTER", "ZKAE_TOPOLOGY", "ZKAE_RESEED_INTERVAL",
                   "ZKAE_CAPS", "ZKAE_ELIGIBILITY", "ZKAE_TROJAN", "ZKAE_LIE", "ZKAE_SWAP"}
        if set(faults or {}) - allowed:
            raise ValueError("unknown lab fault input")
        env.update(faults or {})
        env.update(ZKAE_BOOT_ID=str(boot), ZKAE_DOMAIN_ID=str(domain), ZKAE_DOMAIN_GENERATION=str(generation))
        self._err = tempfile.TemporaryFile()
        self._tmp = tempfile.TemporaryDirectory(prefix="zkae-ipc-")
        command_path = Path(self._tmp.name) / "commands"
        os.mkfifo(command_path, 0o600)
        self._input_fd = os.open(command_path, os.O_RDWR)
        self._selector = selectors.DefaultSelector()
        self._p = None
        self._buffer = bytearray()
        try:
            self._p = subprocess.Popen([os.environ.get("SPIKE", "spike"), "-m64",
                f"--extlib={HERE / 'build/libzkre_legacy.so'}", "--isa=rv64gc_xzkae",
                pk, str(HERE / "build/collector"), str(command_path)], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=self._err, env=env, bufsize=0)
            self._selector.register(self._p.stdout, selectors.EVENT_READ)
            if self._line() != "READY 1 5": raise RuntimeError("collector protocol mismatch")
        except Exception:
            self.close(); raise

    def _line(self):
        deadline = time.monotonic() + self.timeout
        while b"\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._selector.select(remaining):
                raise RuntimeError("Spike collector timed out")
            data = os.read(self._p.stdout.fileno(), 4096)
            if not data:
                self._err.seek(0)
                raise RuntimeError("Spike exited: " + self._err.read(2048).decode(errors="replace"))
            self._buffer.extend(data)
            if len(self._buffer) > 8192: raise RuntimeError("collector response too large")
        line, _, rest = self._buffer.partition(b"\n")
        self._buffer = bytearray(rest)
        return line.decode("ascii").strip()

    def command(self, text):
        if "\n" in text or len(text) > 500: raise ValueError("invalid protocol command")
        command = (text + "\n").encode("ascii")
        if os.write(self._input_fd, command) != len(command):
            raise RuntimeError("incomplete collector command")
        result = self._line()
        if result.startswith("ERR "): raise ValueError(result[4:])
        return result

    def close(self):
        if getattr(self, "_p", None):
            if self._p.poll() is None:
                self._p.terminate()
                try: self._p.wait(timeout=3)
                except subprocess.TimeoutExpired: self._p.kill(); self._p.wait()
            self._p.stdout.close()
            self._p = None
        if getattr(self, "_input_fd", None) is not None:
            os.close(self._input_fd)
            self._input_fd = None
            self._selector.close()
            self._err.close()
            self._tmp.cleanup()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()
