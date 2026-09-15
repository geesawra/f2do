#!/bin/sh

set -eu

DISPLAY_WIDTH="${DISPLAY_WIDTH:-1440}"
DISPLAY_HEIGHT="${DISPLAY_HEIGHT:-900}"
DISPLAY_DEPTH="${DISPLAY_DEPTH:-24}"
START_URL="${START_URL:-https://webauthn.io/}"

case "${DISPLAY_WIDTH}:${DISPLAY_HEIGHT}:${DISPLAY_DEPTH}" in
    *[!0-9:]*|:*|*::*|*:)
        echo "Invalid display dimensions" >&2
        exit 1
        ;;
esac

Xvfb "${DISPLAY}" \
    -screen 0 "${DISPLAY_WIDTH}x${DISPLAY_HEIGHT}x${DISPLAY_DEPTH}" \
    -nolisten tcp \
    -ac &
xvfb_pid=$!

display_number="${DISPLAY#:}"
attempt=0
while [ ! -S "/tmp/.X11-unix/X${display_number}" ]; do
    attempt=$((attempt + 1))
    if [ "${attempt}" -ge 50 ]; then
        echo "Timed out waiting for Xvfb" >&2
        exit 1
    fi
    sleep 0.1
done

openbox --sm-disable &
openbox_pid=$!

x11vnc \
    -display "${DISPLAY}" \
    -nopw \
    -forever \
    -shared \
    -listen 0.0.0.0 \
    -rfbport 5900 \
    -noxdamage \
    -quiet \
    -repeat &
vnc_pid=$!

websockify \
    --web=/usr/share/novnc \
    0.0.0.0:6080 \
    127.0.0.1:5900 &
novnc_pid=$!

chromium_bin=$(command -v chromium-browser || command -v chromium)

cleanup() {
    kill "${novnc_pid}" "${vnc_pid}" "${openbox_pid}" "${xvfb_pid}" 2>/dev/null || true
    wait "${novnc_pid}" "${vnc_pid}" "${openbox_pid}" "${xvfb_pid}" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

dbus-run-session -- "${chromium_bin}" \
    --display="${DISPLAY}" \
    --disable-background-networking \
    --disable-dev-shm-usage \
    --disable-gpu \
    --no-default-browser-check \
    --no-first-run \
    --no-sandbox \
    --password-store=basic \
    --start-maximized \
    --user-data-dir="${HOME}/profile" \
    --window-size="${DISPLAY_WIDTH},${DISPLAY_HEIGHT}" \
    "${START_URL}"
