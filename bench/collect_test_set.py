#!/usr/bin/env python3
"""Verify or fetch pinned upstream test-set source files."""

import argparse
import hashlib
import json
import re
import sys
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "bench" / "test-set.json"
DEFAULT_OUTPUT = ROOT / "output" / "test-set-sources"


def safe_relative(value):
    path = PurePosixPath(value)
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"invalid relative path: {value}")
    return path


def collect_assets(manifest):
    """Validate the fixed version pairs and yield uniquely addressed assets."""
    names = set(manifest["existing_development_targets"])
    for target in manifest["targets"]:
        name = target["id"]
        if name in names or not re.fullmatch(r"[a-z0-9-]+", name):
            raise ValueError(f"invalid or duplicate target: {name}")
        names.add(name)
        if target["group"] not in ("validation", "final"):
            raise ValueError(f"{name}: invalid split")
        cases = [case["id"] for key in ("train", "held_out") for case in target[key]]
        if not target["train"] or not target["held_out"] or len(cases) != len(set(cases)):
            raise ValueError(f"{name}: missing or overlapping cases")
        versions = target["versions"]
        if len(versions) != 2 or len({v["version"] for v in versions}) != 2:
            raise ValueError(f"{name}: expected two distinct versions")
        if len({v["commit"] for v in versions}) != 2:
            raise ValueError(f"{name}: expected two distinct source commits")
        path_sets = []
        for version in versions:
            number = version["version"]
            commit = version["commit"]
            if not re.fullmatch(r"[0-9A-Za-z.-]+", number):
                raise ValueError(f"{name}: invalid version")
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ValueError(f"{name}/{number}: invalid commit")
            paths = set()
            for asset in version["assets"]:
                path = safe_relative(asset["path"])
                expected_url = f"https://raw.githubusercontent.com/{target['repository']}/{commit}/{path}"
                if path in paths or asset["url"] != expected_url:
                    raise ValueError(f"{name}/{number}: duplicate or unpinned asset {path}")
                if not re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]) or asset["bytes"] <= 0:
                    raise ValueError(f"{name}/{number}: invalid checksum or length for {path}")
                paths.add(path)
                relative = safe_relative(f"{name}/{number}/{path}")
                yield relative, asset
            path_sets.append(paths)
        if not path_sets[0] or path_sets[0] != path_sets[1]:
            raise ValueError(f"{name}: upstream reference files differ across version pair")


def matches(data, asset):
    return len(data) == asset["bytes"] and hashlib.sha256(data).hexdigest() == asset["sha256"]


def verify_asset(output, relative, asset, fetch):
    destination = output / relative
    if destination.is_file() and matches(destination.read_bytes(), asset):
        return False
    if not fetch:
        raise ValueError(f"missing or checksum mismatch: {destination}")
    with urllib.request.urlopen(asset["url"], timeout=40) as response:
        data = response.read(asset["bytes"] + 1)
    if not matches(data, asset):
        raise ValueError(f"download does not match manifest: {asset['url']}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
        temp_path = Path(temporary.name)
        try:
            temporary.write(data)
            temporary.close()
            temp_path.replace(destination)
        finally:
            temp_path.unlink(missing_ok=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="download missing or mismatched files")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    try:
        manifest = json.loads(MANIFEST.read_text())
        assets = list(collect_assets(manifest))
        # Several upstream fixtures are Go tests. Establish the nested module
        # before fetching them so even interrupted downloads stay outside the
        # SandSmith module when running go test ./... .
        if args.fetch:
            args.output.mkdir(parents=True, exist_ok=True)
        module = args.output / "go.mod"
        if args.output.is_dir() and not module.exists():
            module.write_text("module sandsmith-test-set-sources\n\ngo 1.23\n")
        downloaded = sum(verify_asset(args.output, path, asset, args.fetch)
                         for path, asset in assets)
    except (ValueError, OSError, KeyError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"Verified {len(assets)} pinned files for {len(manifest['targets'])} targets "
          f"({downloaded} downloaded).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
