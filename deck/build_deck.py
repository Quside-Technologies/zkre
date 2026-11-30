#!/usr/bin/env python3
"""Compatibility entrypoint for the current Zkre slide builder."""
import os
from pathlib import Path
import subprocess
import sys
subprocess.run([os.environ.get("NODE", "node"), str(Path(__file__).with_suffix(".mjs")), *sys.argv[1:]], check=True)
