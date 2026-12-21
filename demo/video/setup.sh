#!/usr/bin/env bash
# Installs the demo video's recording tools into output/demo-video (git-ignored):
# xterm.js (draws the terminals) and Playwright (drives the system Chrome; no browser download).
set -euo pipefail
DEST=$(cd "$(dirname "$0")/../.." && pwd)/output/demo-video
mkdir -p "$DEST"
(cd "$DEST" && npm install --no-audit --no-fund --silent @xterm/xterm@5.5.0)
[ -x "$DEST/venv/bin/python" ] || python3 -m venv "$DEST/venv"
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 "$DEST/venv/bin/pip" install -q playwright
