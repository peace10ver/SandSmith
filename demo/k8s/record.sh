#!/usr/bin/env bash
# Record the k9s demo: fresh deployment, scripted session, asciicast -> GIF.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/demo/versions.env"
TOOLS=$ROOT/output/_toolchain/demo
OUT=${OUT:-$ROOT/output/demo}
# The k9s checksum is of its release tarball (checked at download); these are the binaries.
echo "$ASCIINEMA_SHA256  $TOOLS/asciinema" | sha256sum -c --quiet
echo "$AGG_SHA256  $TOOLS/agg" | sha256sum -c --quiet
[[ $("$TOOLS/k9s" version -s | awk '/Version/ {print $2}') == "$K9S_VERSION" ]]
"$ROOT/demo/k8s/setup.sh"
sleep 12  # client traffic makes each nginx worker cross accept4
"$TOOLS/asciinema" rec --headless --overwrite --window-size 140x38 --idle-time-limit 3 \
  -c "python3 $ROOT/demo/k8s/drive.py" "$OUT/sandsmith-k9s.cast"
"$TOOLS/agg" --font-size 15 --speed 1.2 --last-frame-duration 4 "$OUT/sandsmith-k9s.cast" "$OUT/sandsmith-k9s.gif"
VENV=$TOOLS/venv
[[ -x $VENV/bin/python ]] || { python3 -m venv "$VENV" && "$VENV/bin/pip" install -q "imageio-ffmpeg==$IMAGEIO_FFMPEG_VERSION"; }
FFMPEG=$("$VENV/bin/python" -c "import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())")
"$FFMPEG" -y -loglevel error -i "$OUT/sandsmith-k9s.gif" -movflags +faststart -pix_fmt yuv420p \
  -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" -c:v libx264 -crf 20 "$OUT/sandsmith-k9s.mp4"
ls -la "$OUT"/sandsmith-k9s.*
