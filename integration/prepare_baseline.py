"""Materialize the pinned reviewed simulator into ignored build output.

Reads the vendored v4 files in baseline-v4/ and checks their pinned SHA-256;
never switches branches, merges, or downloads code.
"""

import hashlib
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "baseline-v4"
# Reviewed v4 revision these files were taken from (provenance only; the commit
# is not part of this repository's history).
REV = "1480c5f0b16eba1f0709bec42279c6b2825e95f9"
FILES = {
    "spike/zkae_ext.cc": "33e236b3ead93f2a1d9c014ca2d81b781d220cfa2ad9d5c1eee807b32cf0215a",
    "mini-zkae/architecture_model.py": "cb18fe3ed5db36988ababa34c7b0d5bd513e8d7ab2cc6f643aaba2d9dc9d6630",
    "mini-zkae/zkae_model.py": "5eab735308be6c4f0dcf0c90667355ba636cc1a537d5fba63be4396d1e7ffedf",
    "mini-zkae/layout.md": "a5a09905c8df700bb5e17e23e3842725d92cebb4d0dd59a13da59ecb09eb90d3",
}


# Above are immutable paths in the historical revision and patch, NOT current
# source names. Publish the materialized legacy fixture under today's filenames.
def current_name(name):
    return (
        name.replace("mini-zkae", "mini-zkre")
        .replace("zkae_model", "zkre_model")
        .replace("zkae_ext.cc", "zkre_ext.cc")
    )


def main():
    manifest = {"revision": REV, "files": {}}
    for name, pinned in FILES.items():
        data = (FIXTURE / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != pinned:
            raise SystemExit(
                f"Vendored baseline {name} does not match pinned SHA-256 {pinned}."
            )
        path = HERE / "build" / "baseline" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
        manifest["files"][name] = hashlib.sha256(data).hexdigest()
    patch = HERE / "patches" / "legacy-v5.patch"
    subprocess.run(
        ["git", "apply", "--check", str(patch)],
        cwd=HERE / "build" / "baseline",
        check=True,
    )
    subprocess.run(
        ["git", "apply", str(patch)], cwd=HERE / "build" / "baseline", check=True
    )
    manifest["v5_patch_sha256"] = hashlib.sha256(patch.read_bytes()).hexdigest()
    materialized = {}
    for name in FILES:
        old = HERE / "build" / "baseline" / name
        new = HERE / "build" / "baseline" / current_name(name)
        new.parent.mkdir(parents=True, exist_ok=True)
        new.write_text(old.read_text().replace("zkae_model", "zkre_model"))
        if old != new:
            old.unlink()
        materialized[current_name(name)] = hashlib.sha256(new.read_bytes()).hexdigest()
    old_directory = HERE / "build" / "baseline" / "mini-zkae"
    # Preserve any unrelated files; remove only an empty historical staging dir.
    if old_directory.exists() and not any(old_directory.iterdir()):
        old_directory.rmdir()
    manifest["materialized_files"] = materialized
    (HERE / "build" / "baseline.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"ZKee v5: pinned v4 {REV} + reviewed v5 patch; 224-byte bank")


if __name__ == "__main__":
    main()
