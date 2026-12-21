"""Invoke the actual Go filter generator rather than reimplement its compiler."""
import json
import subprocess
from pathlib import Path

from .seccomp import ROOT


def filter_data(runtime, bpf_tool=None, transition=None, allow_from_clone=False):
    command = [str(Path(bpf_tool).resolve())] if bpf_tool else ["go", "run", "./tools/filter-bpf"]
    command += ["--runtime-profile", str(Path(runtime).resolve())]
    if transition:
        command += ["--transition-syscall", transition]
    if allow_from_clone:
        command += ["--allow-from-clone"]
    return json.loads(subprocess.check_output(command, cwd=ROOT))
