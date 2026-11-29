"""Materialize the pinned reviewed simulator into ignored build output.

Uses local git objects; never switches branches, merges, or downloads code.
"""
import hashlib
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REV = "1480c5f0b16eba1f0709bec42279c6b2825e95f9"
FILES = ("spike/zkae_ext.cc", "mini-zkae/architecture_model.py",
         "mini-zkae/zkae_model.py", "mini-zkae/layout.md")
# Above are immutable paths in the historical git object and patch, NOT current
# source names. Publish the materialized legacy fixture under today's filenames.
def current_name(name):
    return name.replace("mini-zkae", "mini-zkre").replace("zkae_model", "zkre_model").replace("zkae_ext.cc", "zkre_ext.cc")


def main():
    manifest = {"revision": REV, "files": {}}
    for name in FILES:
        try:
            data = subprocess.check_output(["git", "show", f"{REV}:{name}"], cwd=ROOT)
        except subprocess.CalledProcessError as exc:
            raise SystemExit(f"Missing reviewed commit {REV}; fetch it from your authorized ZKee remote first.") from exc
        path = HERE / "build" / "baseline" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
        manifest["files"][name] = hashlib.sha256(data).hexdigest()
    patch = HERE / "patches" / "legacy-v5.patch"
    subprocess.run(["git", "apply", "--check", str(patch)], cwd=HERE / "build" / "baseline", check=True)
    subprocess.run(["git", "apply", str(patch)], cwd=HERE / "build" / "baseline", check=True)
    manifest["v5_patch_sha256"] = hashlib.sha256(patch.read_bytes()).hexdigest()
    materialized = {}
    for name in FILES:
        old = HERE / "build" / "baseline" / name
        new = HERE / "build" / "baseline" / current_name(name)
        new.parent.mkdir(parents=True, exist_ok=True)
        new.write_text(old.read_text().replace("zkae_model", "zkre_model"))
        if old != new: old.unlink()
        materialized[current_name(name)] = hashlib.sha256(new.read_bytes()).hexdigest()
    old_directory = HERE / "build" / "baseline" / "mini-zkae"
    # Preserve any unrelated files; remove only an empty historical staging dir.
    if old_directory.exists() and not any(old_directory.iterdir()): old_directory.rmdir()
    manifest["materialized_files"] = materialized
    (HERE / "build" / "baseline.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"ZKee v5: pinned v4 {REV} + reviewed v5 patch; 224-byte bank")


if __name__ == "__main__":
    main()
