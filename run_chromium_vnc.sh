#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
COMPOSE_FILE="${SCRIPT_DIR}/compose.chromium-vnc.yml"
VENDOR_ID="00001D6B"
PRODUCT_ID="00000105"
SERIAL_NUMBER="12345678"

log() { echo "[chromium-vnc] $*"; }
die() { log "ERROR: $*" >&2; exit 1; }

find_f2do_hidraw_device() {
    local sys_node
    local uevent

    for sys_node in /sys/class/hidraw/hidraw*; do
        [ -e "${sys_node}" ] || continue
        uevent="${sys_node}/device/uevent"
        [ -r "${uevent}" ] || continue
        if grep -Fqx "HID_ID=0003:${VENDOR_ID}:${PRODUCT_ID}" "${uevent}" && \
           grep -Fqx "HID_UNIQ=${SERIAL_NUMBER}" "${uevent}"; then
            printf '/dev/%s\n' "$(basename "${sys_node}")"
            return 0
        fi
    done

    return 1
}

find_f2do_hidg_device() {
    local dev_major_minor
    local dev_file="${SCRIPT_DIR}/setup_dummy_hcd.sh"
    local configfs_dev="/sys/kernel/config/usb_gadget/f2do/functions/hid.usb0/dev"

    [ -x "${dev_file}" ] || return 1
    [ -r "${configfs_dev}" ] || return 1
    read -r dev_major_minor < "${configfs_dev}"
    [ -n "${dev_major_minor}" ] || return 1
    printf '/dev/hidg%s\n' "${dev_major_minor##*:}"
}

cleanup() {
    docker compose -f "${COMPOSE_FILE}" down --remove-orphans --volumes >/dev/null 2>&1 || true
}

command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker info >/dev/null 2>&1 || die "the Docker daemon is unavailable to the current user"
[ -d /run/udev ] || die "/run/udev is unavailable"

if [ -z "${F2DO_HIDRAW:-}" ]; then
    F2DO_HIDRAW=$(find_f2do_hidraw_device) || \
        die "the F2Do hidraw device was not found; bring up dummy_hcd first"
fi
[ -c "${F2DO_HIDRAW}" ] || die "${F2DO_HIDRAW} is not a character device"
[ -r "${F2DO_HIDRAW}" ] && [ -w "${F2DO_HIDRAW}" ] || \
    die "the current user needs read/write access to ${F2DO_HIDRAW}"

if [ -z "${F2DO_HIDG:-}" ]; then
    F2DO_HIDG=$(find_f2do_hidg_device) || \
        die "the F2Do hidg device was not found; bring up dummy_hcd first"
fi
[ -c "${F2DO_HIDG}" ] || die "${F2DO_HIDG} is not a character device"
[ -r "${F2DO_HIDG}" ] && [ -w "${F2DO_HIDG}" ] || \
    die "the current user needs read/write access to ${F2DO_HIDG}"

VNC_PORT="${VNC_PORT:-5900}"
case "${VNC_PORT}" in
    ''|*[!0-9]*) die "VNC_PORT must be numeric" ;;
esac
if [ "${VNC_PORT}" -lt 1 ] || [ "${VNC_PORT}" -gt 65535 ]; then
    die "VNC_PORT must be between 1 and 65535"
fi

NOVNC_PORT="${NOVNC_PORT:-6080}"
case "${NOVNC_PORT}" in
    ''|*[!0-9]*) die "NOVNC_PORT must be numeric" ;;
esac
if [ "${NOVNC_PORT}" -lt 1 ] || [ "${NOVNC_PORT}" -gt 65535 ]; then
    die "NOVNC_PORT must be between 1 and 65535"
fi

DEMO_PORT="${DEMO_PORT:-8080}"
case "${DEMO_PORT}" in
    ''|*[!0-9]*) die "DEMO_PORT must be numeric" ;;
esac
if [ "${DEMO_PORT}" -lt 1 ] || [ "${DEMO_PORT}" -gt 65535 ]; then
    die "DEMO_PORT must be between 1 and 65535"
fi

HOST_UID=$(id -u)
HOST_GID=$(id -g)
START_URL="${START_URL:-http://localhost:8080}"
DISPLAY_WIDTH="${DISPLAY_WIDTH:-1440}"
DISPLAY_HEIGHT="${DISPLAY_HEIGHT:-900}"
DISPLAY_DEPTH="${DISPLAY_DEPTH:-24}"

export F2DO_HIDRAW F2DO_HIDG VNC_PORT NOVNC_PORT DEMO_PORT HOST_UID HOST_GID
export START_URL DISPLAY_WIDTH DISPLAY_HEIGHT DISPLAY_DEPTH

trap cleanup EXIT HUP INT TERM
cleanup

log "F2Do device: ${F2DO_HIDRAW}"
log "F2Do gadget: ${F2DO_HIDG}"
log "VNC address: 0.0.0.0:${VNC_PORT}"
log "noVNC address: 0.0.0.0:${NOVNC_PORT}"
if command -v tailscale >/dev/null 2>&1; then
    tailscale_ip=$(tailscale ip -4 2>/dev/null | head -n1 || true)
    if [ -n "${tailscale_ip}" ]; then
        log "Tailscale VNC: ${tailscale_ip}:${VNC_PORT}"
        log "Tailscale browser: http://${tailscale_ip}:${NOVNC_PORT}/?autoconnect=true&reconnect=true&resize=scale&view_clip=true"
    fi
fi
log "Demo RP: http://localhost:${DEMO_PORT} (host)"
log "Browser start URL: ${START_URL}"
log "VNC and noVNC authentication are disabled; anyone who can reach either port can control the browser."
log "Press Ctrl+C to destroy the authenticator, relying party, browser, and their state."

docker compose -f "${COMPOSE_FILE}" up --build --force-recreate --remove-orphans
