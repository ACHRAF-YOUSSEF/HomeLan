#!/usr/bin/env bash
# Run inside a private Xvfb display. Exercise the same command developers use.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
export XDG_DATA_HOME="$work/data" XDG_CACHE_HOME="$work/cache" XDG_CONFIG_HOME="$work/config"
export GDK_BACKEND=x11 WEBKIT_DISABLE_DMABUF_RENDERER=1
unset WAYLAND_DISPLAY
setsid bun dev >"$work/dev.log" 2>&1 &
pid=$!
cleanup() {
  kill -TERM -- "-$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT

# Allow a cold Rust build, then give the webview 15 seconds to paint.
for ((i=0; i<1200; i++)); do
  if ! kill -0 "$pid" 2>/dev/null; then
    tail -20 "$work/dev.log"
    exit 1
  fi
  window=$(xdotool search --onlyvisible --name '^Homelan$' 2>/dev/null || true)
  if [[ -n "$window" ]]; then break; fi
  sleep 0.5
done
if [[ -z "$window" ]]; then
  echo "Homelan window did not open" >&2
  exit 1
fi
db="$work/data/app.homelan.desktop/portwatch.db"
for ((i=0; i<26; i++)); do
  if [[ -s "$db" ]]; then break; fi
  sleep 0.5
done
sleep 2
colors=$(magick import -window "$window" -format '%k' info:)
if [[ ! -s "$db" || "$colors" -le 100 ]]; then
  echo "Homelan startup failed. Distinct window colors = $colors" >&2
  exit 1
fi
echo "Homelan initialized the database and rendered the window ($colors colors)"
