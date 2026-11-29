"""Prepare/build/boot pinned Salus with an optional build-only portability fix.

This is NOT the ZKee-enhanced Salus implementation. Reports distinguish an
upstream guest test from independent remote cryptographic verification.
All downloaded sources, logs and outputs stay below the ignored build tree.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"
SOURCE = BUILD / "salus"
PINS = json.loads((HERE / "upstreams.json").read_text())
PORTABILITY_PATCH = HERE / "patches/salus-portable-linker.patch"
PORTABILITY_REPLACEMENTS = {
    "lds.bzl": [('substitutions = {"{LVL}": ctx.var["COMPILATION_MODE"]}',
                 'substitutions = {\n            "{BIN_DIR}": ctx.bin_dir.path,\n'
                 '            "{BIN_SYMBOL}": ctx.bin_dir.path.replace("/", "_").replace("-", "_").replace(".", "_"),\n        }')],
    "src/salus_lds.tmpl": [
        ("bazel-out/k8-{LVL}/bin/umode.o", "{BIN_DIR}/umode.o"),
        ("_binary_bazel_out_k8_{LVL}_bin_u_mode_umode_start", "_binary_{BIN_SYMBOL}_u_mode_umode_start"),
        ("_binary_bazel_out_k8_{LVL}_bin_u_mode_umode_size", "_binary_{BIN_SYMBOL}_u_mode_umode_size"),
    ],
}


def artifact_hashes():
    return {name: hashlib.sha256((SOURCE / "bazel-bin" / name).read_bytes()).hexdigest()
            for name in ("salus", "test-workloads/tellus_guestvm")}


def git(*args, cwd=SOURCE):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()


def verify_checkout():
    if git("rev-parse", "HEAD") != PINS["salus"]["revision"]:
        raise RuntimeError("Salus revision differs from pinned baseline; not changing it")
    status = git("status", "--porcelain", "--untracked-files=normal")
    if status:
        changed = set(git("diff", "HEAD", "--name-only").splitlines())
        if changed != set(PORTABILITY_REPLACEMENTS) or "??" in status or git("diff", "--cached", "--name-only"):
            raise RuntimeError("Salus has changes beyond the exact build-only patch; left untouched")
        for name, replacements in PORTABILITY_REPLACEMENTS.items():
            original = subprocess.check_output(["git", "show", f"HEAD:{name}"], cwd=SOURCE).decode()
            for old, new in replacements:
                if original.count(old) != 1: raise RuntimeError("Unexpected baseline patch context")
                original = original.replace(old, new)
            if (SOURCE / name).read_text() != original:
                raise RuntimeError("Salus differs from the approved build-only patch; left untouched")
    statuses = git("submodule", "status", "--recursive").splitlines()
    # check_output().strip() removes the first entry's leading space only.
    if not statuses or any(s.startswith(("-", "+", "U")) for s in statuses):
        raise RuntimeError("Submodules are missing or differ from their gitlink pins")
    if git("rev-parse", "HEAD", cwd=SOURCE / "sbi-rs") != PINS["salus_sbi"]["revision"]:
        raise RuntimeError("SBI submodule differs from integration pin")
    return statuses


def prepare(portability=False):
    BUILD.mkdir(exist_ok=True)
    if not SOURCE.exists():
        subprocess.run(["git", "clone", PINS["salus"]["repository"], str(SOURCE)], check=True)
        subprocess.run(["git", "checkout", "--detach", PINS["salus"]["revision"]], cwd=SOURCE, check=True)
    else:
        verify_checkout()
    subprocess.run(["git", "submodule", "update", "--init", "--recursive"], cwd=SOURCE, check=True)
    if portability and not git("status", "--porcelain"):
        subprocess.run(["git", "apply", "--check", str(PORTABILITY_PATCH)], cwd=SOURCE, check=True)
        subprocess.run(["git", "apply", str(PORTABILITY_PATCH)], cwd=SOURCE, check=True)
    return verify_checkout()


def assess_boot(log, returncode, timed_out=False):
    """Upstream serial checks are necessary, not remote attestation proof."""
    attestation = bool(re.search(r"^PASS: test attestation\s*$", log, re.M))
    failure = bool(re.search(r"^FAIL:|\bpanic(?:ked)?\b", log, re.M | re.I))
    shutdown = "Guest VM requested shutdown" in log
    return {
        "boot_smoke_passed": returncode == 0 and not timed_out and attestation and shutdown and not failure,
        "guest_attestation_test_passed": attestation,
        "guest_shutdown_seen": shutdown,
        "failure_marker_seen": failure,
        "iommu_unavailable": "No IOMMU found!" in log,
        "device_assignment_isolation_validated": False,
        "timed_out": timed_out,
        "independent_remote_verification": "not_performed",
        "zkae_integrated": False,
    }


def logged_run(command, name, timeout, env=None):
    log_path = BUILD / f"salus-{name}.log"
    timed_out = False
    with log_path.open("w") as output:
        process = subprocess.Popen(command, cwd=SOURCE, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT, env=env,
                                   start_new_session=True)
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                returncode = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                returncode = process.wait()
    return returncode, timed_out, log_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "build", "boot"))
    parser.add_argument("--bazel", default=str(BUILD / "tools/bazel"))
    parser.add_argument("--qemu", default=shutil.which("qemu-system-riscv64"))
    parser.add_argument("--macos-toolchain", action="store_true",
                        help="use installed Homebrew RV64 compiler, not upstream Linux binaries")
    parser.add_argument("--timeout", type=int, default=1200)
    args = parser.parse_args()
    if args.timeout <= 0: parser.error("timeout must be positive")
    report = {"stage": args.stage, "revision": PINS["salus"]["revision"], "passed": False,
              "recorded_at": datetime.now(timezone.utc).isoformat(),
              "independent_remote_verification": "not_performed", "zkae_integrated": False}
    BUILD.mkdir(exist_ok=True)
    try:
        report["submodules"] = prepare(args.macos_toolchain) if args.stage == "prepare" else verify_checkout()
        if git("status", "--porcelain"):
            report["build_only_patch_sha256"] = hashlib.sha256(PORTABILITY_PATCH.read_bytes()).hexdigest()
        if args.stage == "prepare":
            report["passed"] = True
        elif args.stage == "build":
            bazel = str(Path(args.bazel).resolve())
            version = subprocess.check_output([bazel, "--batch", f"--output_user_root={BUILD / 'bazel-cache'}", "version"], cwd=SOURCE, text=True)
            if "Build label: 6.0.0" not in version: raise RuntimeError("Baseline requires Bazel 6.0.0")
            report["bazel_sha256"] = hashlib.sha256(Path(bazel).read_bytes()).hexdigest()
            command = [bazel, "--batch", f"--output_user_root={BUILD / 'bazel-cache'}",
                       "build", "//:salus-all", "--jobs=4"]
            if args.macos_toolchain:
                command.append(f"--override_repository=aarch64-macos_riscv64_elf_toolchain={HERE / 'salus_macos_toolchain'}")
                command.append("--host_cpu=darwin")
                command.append("--cpu=darwin")
                report["build_adapter"] = "local macOS Homebrew RV64 toolchain"
                report["compiler_version"] = subprocess.check_output(
                    ["/opt/homebrew/bin/riscv64-unknown-elf-gcc", "--version"], text=True).splitlines()[0]
            code, timeout, path = logged_run(command, "build", args.timeout)
            report.update(returncode=code, timed_out=timeout, log=str(path), passed=code == 0 and not timeout)
            if report["passed"]: report["artifact_sha256"] = artifact_hashes()
        else:
            if not args.qemu: raise RuntimeError("QEMU is not installed; provide --qemu")
            qemu = str(Path(args.qemu).resolve())
            report["qemu_version"] = subprocess.check_output([qemu, "--version"], text=True).splitlines()[0]
            report["qemu_sha256"] = hashlib.sha256(Path(qemu).read_bytes()).hexdigest()
            previous_build = json.loads((BUILD / "salus-build.json").read_text())
            if (not previous_build.get("passed") or previous_build.get("revision") != report["revision"]
                    or previous_build.get("build_only_patch_sha256") != report.get("build_only_patch_sha256")
                    or previous_build.get("artifact_sha256") != artifact_hashes()):
                raise RuntimeError("Build record is absent/stale; rebuild before booting")
            report["artifact_sha256"] = previous_build["artifact_sha256"]
            # Exact upstream common_variables configuration, no network device.
            command = [qemu, "-M", "virt,aia=aplic-imsic,aia-guests=5", "-cpu",
                "rv64,v=on,vlen=256,elen=64,smaia=true,ssaia=true,sscofpmf=true,smstateen=true",
                "-smp", "2", "-m", "2048", "-nographic", "-nic", "none", "-kernel", "bazel-bin/salus",
                "-device", "guest-loader,kernel=bazel-bin/test-workloads/tellus_guestvm,addr=0xc0200000",
                "-device", "riscv-iommu-pci,vendor-id=0x1efd,device-id=0xedf1"]
            for binary in ("salus", "test-workloads/tellus_guestvm"):
                if not (SOURCE / "bazel-bin" / binary).is_file(): raise RuntimeError("Build Salus before booting")
            code, timeout, path = logged_run(command, "boot", args.timeout)
            report.update(assess_boot(path.read_text(errors="replace"), code, timeout))
            report.update(returncode=code, log=str(path), passed=report["boot_smoke_passed"])
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    report_path = BUILD / f"salus-{args.stage}.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
