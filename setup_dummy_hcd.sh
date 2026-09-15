#!/usr/bin/env bash
#
# setup_dummy_hcd.sh — Load dummy_hcd and register a USB HID gadget via configfs
#
# Usage:
#   sudo ./setup_dummy_hcd.sh up <binary_report_desc_file>
#   sudo ./setup_dummy_hcd.sh down
#   sudo ./setup_dummy_hcd.sh status
#

set -euo pipefail

# ── Constants ────────────────────────────────────────────────────────────────
GADGET_NAME="f2do"
VENDOR_ID="0x1d6b"
PRODUCT_ID="0x0105"
SERIAL_NUMBER="12345678"
MANUFACTURER="F2Do"
PRODUCT_DESC="F2Do USB HID"
DEVICE_WAIT_ATTEMPTS=50
DEVICE_WAIT_INTERVAL="0.1"

# Configfs mount point
CONFIGFS_ROOT="/sys/kernel/config"
CFG_PATH="${CONFIGFS_ROOT}/usb_gadget/${GADGET_NAME}"
UDC_PATH="/sys/class/udc"

# Global: holds the UDC name after load_udc() runs
CURRENT_UDC=""

# ── Helpers ──────────────────────────────────────────────────────────────────
log()  { echo "[setup_dummy_hcd] $*"; }
die()  { log "ERROR: $*"; exit 1; }
info() { log "INFO: $*"; }

find_f2do_hidg_device() {
    local dev_major_minor
    local dev_file="${CFG_PATH}/functions/hid.usb0/dev"

    [ -r "${dev_file}" ] || return 1
    read -r dev_major_minor < "${dev_file}"
    [ -n "${dev_major_minor}" ] || return 1

    printf '/dev/hidg%s\n' "${dev_major_minor##*:}"
}

find_f2do_hidraw_device() {
    local expected_hid_id
    local sys_node
    local uevent

    expected_hid_id=$(printf 'HID_ID=0003:%08X:%08X' "$((VENDOR_ID))" "$((PRODUCT_ID))")
    for sys_node in /sys/class/hidraw/hidraw*; do
        [ -e "${sys_node}" ] || continue
        uevent="${sys_node}/device/uevent"
        [ -r "${uevent}" ] || continue
        if grep -Fqx "${expected_hid_id}" "${uevent}" && \
           grep -Fqx "HID_UNIQ=${SERIAL_NUMBER}" "${uevent}"; then
            printf '/dev/%s\n' "$(basename "${sys_node}")"
            return 0
        fi
    done

    return 1
}

wait_for_device_node() {
    local device="$1"
    local attempt

    for ((attempt = 0; attempt < DEVICE_WAIT_ATTEMPTS; attempt++)); do
        [ -c "${device}" ] && return 0
        sleep "${DEVICE_WAIT_INTERVAL}"
    done

    return 1
}

wait_for_f2do_hidraw_device() {
    local device
    local attempt

    for ((attempt = 0; attempt < DEVICE_WAIT_ATTEMPTS; attempt++)); do
        device=$(find_f2do_hidraw_device || true)
        if [ -n "${device}" ] && [ -c "${device}" ]; then
            printf '%s\n' "${device}"
            return 0
        fi
        sleep "${DEVICE_WAIT_INTERVAL}"
    done

    return 1
}

grant_device_access() {
    local target_user="${SUDO_USER:-}"
    local target_group
    local hidg_device
    local hidraw_device

    if [ -z "${target_user}" ] || [ "${target_user}" = "root" ]; then
        info "No non-root sudo user detected; HID device nodes remain root-owned."
        return
    fi
    if ! id "${target_user}" >/dev/null 2>&1; then
        die "Invoking user ${target_user} does not exist."
    fi
    target_group=$(id -gn "${target_user}")

    hidg_device=$(find_f2do_hidg_device) || \
        die "Could not determine the gadget-side HID device node."
    wait_for_device_node "${hidg_device}" || \
        die "Timed out waiting for ${hidg_device}."
    hidraw_device=$(wait_for_f2do_hidraw_device) || \
        die "Timed out waiting for the F2Do host-side hidraw device."

    chown "${target_user}:${target_group}" "${hidg_device}" "${hidraw_device}" || \
        die "Failed to assign HID device nodes to ${target_user}:${target_group}."
    chmod 0600 "${hidg_device}" "${hidraw_device}" || \
        die "Failed to set HID device node permissions."

    info "Granted ${target_user}:${target_group} access to ${hidg_device} and ${hidraw_device}."
}

# ── Step 0: Ensure configfs is mounted ──────────────────────────────────────
mount_configfs() {
    log "Step 0: Checking configfs mount..."

    if ! mount | grep -q "configfs on ${CONFIGFS_ROOT}"; then
        mount -t configfs configfs "${CONFIGFS_ROOT}" || \
            die "Failed to mount configfs at ${CONFIGFS_ROOT}. Is CONFIG_USB_CONFIGFS enabled?"
        info "Mounted configfs at ${CONFIGFS_ROOT}."
    else
        info "configfs already mounted at ${CONFIGFS_ROOT}."
    fi
}

# ── Step -0: Load libcomposite ──────────────────────────────────────────────
load_libcomposite() {
    log "Step -0: Loading libcomposite module..."

    if ! lsmod | grep -q "^libcomposite"; then
        modprobe libcomposite || \
            die "Failed to load libcomposite. Is CONFIG_USB_LIBCOMPOSITE enabled?"
        info "libcomposite loaded."
    else
        info "libcomposite already loaded."
    fi
}

# ── Step 1: Load dummy_hcd module ───────────────────────────────────────────
load_udc_module() {
    log "Step 1: Loading dummy_hcd module..."

    # Try loading with name parameter first, then without
    if ! modprobe dummy_hcd name="${GADGET_NAME}" 2>/dev/null; then
        log "name= parameter not accepted, trying without..."
        modprobe dummy_hcd 2>/dev/null || \
            die "Failed to load dummy_hcd. Is CONFIG_USB_DUMMY_HCD built into your kernel?"
    fi

    info "Module loaded (modprobe succeeded)."

    CURRENT_UDC=$(ls "${UDC_PATH}/" 2>/dev/null | head -n1 || true)
    [ -n "${CURRENT_UDC}" ] || \
        die "No UDC available in ${UDC_PATH}. Is dummy_hcd loaded?"

    info "Available UDCs: $(ls "${UDC_PATH}/" 2>/dev/null | tr '\n' ' ')"
    info "Step 1 done. Using UDC: ${CURRENT_UDC}"
}

# ── Step 2: Create configfs gadget structure ────────────────────────────────
create_gadget_dir() {
    log "Step 2: Creating configfs gadget at ${CFG_PATH}..."

    mkdir -p "${CFG_PATH}"
    mkdir -p "${CFG_PATH}/configs/c.1"
    mkdir -p "${CFG_PATH}/functions/hid.usb0"

    info "Directory structure created."
}

# ── Step 3: Write device descriptor ─────────────────────────────────────────
write_device_descriptor() {
    log "Step 3: Writing device descriptor..."

    local p="${CFG_PATH}"
    echo "${VENDOR_ID}"      > "${p}/idVendor"
    echo "${PRODUCT_ID}"     > "${p}/idProduct"
    echo "0x0100"            > "${p}/bcdDevice"
    echo "0x0200"            > "${p}/bcdUSB"
    echo "0x00"              > "${p}/bDeviceClass"
    echo "0x00"              > "${p}/bDeviceSubClass"
    echo "0x00"              > "${p}/bDeviceProtocol"
    # Device strings go under strings/0x409 (US English)
    mkdir -p "${p}/strings/0x409"
    echo "${SERIAL_NUMBER}"  > "${p}/strings/0x409/serialnumber"
    echo "${MANUFACTURER}"   > "${p}/strings/0x409/manufacturer"
    echo "${PRODUCT_DESC}"   > "${p}/strings/0x409/product"

    info "Step 3 done."
}

# ── Step 4: Write HID report descriptor from file ───────────────────────────
write_hid_report_descriptor() {
    local desc_file="$1"

    log "Step 4: Writing HID report descriptor from ${desc_file}..."

    [ -f "${desc_file}" ] || die "File not found: ${desc_file}"

    cp "${desc_file}" "${CFG_PATH}/functions/hid.usb0/report_desc"

    # Set report length explicitly (kernel may not auto-detect)
    echo 64 > "${CFG_PATH}/functions/hid.usb0/report_length"

    info "Step 4 done. Descriptor size: $(wc -c < "${CFG_PATH}/functions/hid.usb0/report_desc") bytes"
}

# ── Step 5: Create symlink + bind to UDC ────────────────────────────────────
bind_gadget() {
    log "Step 5: Binding gadget to UDC '${CURRENT_UDC}'..."

    # Symlink function into config
    ln -sf "${CFG_PATH}/functions/hid.usb0" "${CFG_PATH}/configs/c.1/"

    # Write power (100 mA = 0x32)
    echo "0x32" > "${CFG_PATH}/configs/c.1/MaxPower"

    # Bind: write UDC name into the gadget's UDC file
    echo "${CURRENT_UDC}" > "${CFG_PATH}/UDC"

    grant_device_access

    info "Step 5 done. Gadget bound and active."
}

# ── FULL SETUP ──────────────────────────────────────────────────────────────
do_setup() {
    local desc_file="$1"

    echo ""
    log "═══════════════════════════════════════════"
    log " Setting up HID gadget: ${GADGET_NAME}"
    log "═══════════════════════════════════════════"
    echo ""

    mount_configfs
    load_libcomposite
    load_udc_module
    create_gadget_dir
    write_device_descriptor
    write_hid_report_descriptor "${desc_file}"
    bind_gadget

    echo ""
    log "✓ HID gadget is UP!"
    echo ""
    echo "  UDC:      ${CURRENT_UDC}"
    echo "  ConfigFS: ${CFG_PATH}"
    echo "  Report:   ${CFG_PATH}/functions/hid.usb0/report_desc"
    echo ""
    echo "  Check with: sudo $0 status"
    echo "  Tear down:  sudo $0 down"
    echo ""
}

# ── TEARDOWN ────────────────────────────────────────────────────────────────
do_teardown() {
    log "═══════════════════════════════════════════"
    log " Tearing down gadget: ${GADGET_NAME}"
    log "═══════════════════════════════════════════"

    # 1. Unbind gadget (write empty UDC)
    if [ -f "${CFG_PATH}/UDC" ]; then
        echo "" > "${CFG_PATH}/UDC" 2>/dev/null || true
        info "Gadget unbound."
    fi

    # 2. Remove configfs tree (must use rmdir in reverse order, not rm -rf)
    if [ -d "${CFG_PATH}" ]; then
        # Remove symlink from config
        rm -f "${CFG_PATH}/configs/c.1/hid.usb0" 2>/dev/null || true
        # Remove config strings dir
        rmdir "${CFG_PATH}/configs/c.1/strings" 2>/dev/null || true
        # Remove config dir
        rmdir "${CFG_PATH}/configs/c.1" 2>/dev/null || true
        rmdir "${CFG_PATH}/configs" 2>/dev/null || true
        # Remove function dir
        rmdir "${CFG_PATH}/functions/hid.usb0" 2>/dev/null || true
        rmdir "${CFG_PATH}/functions" 2>/dev/null || true
        # Remove strings dir
        rmdir "${CFG_PATH}/strings/0x409" 2>/dev/null || true
        rmdir "${CFG_PATH}/strings" 2>/dev/null || true
        # Remove remaining subdirs
        rmdir "${CFG_PATH}/os_desc" 2>/dev/null || true
        rmdir "${CFG_PATH}/webusb" 2>/dev/null || true
        # Remove the gadget itself
        rmdir "${CFG_PATH}" 2>/dev/null || true
        info "ConfigFS gadget removed."
    fi

    # 3. Unload module
    if lsmod | grep -q "^dummy_hcd"; then
        rmmod dummy_hcd 2>/dev/null && info "Module unloaded." || true
    else
        info "Module not loaded."
    fi

    # 4. Unmount configfs if we mounted it
    if mount | grep -q "configfs on ${CONFIGFS_ROOT}"; then
        umount "${CONFIGFS_ROOT}" 2>/dev/null && info "Unmounted configfs." || true
    fi

    log "Done."
}

# ── STATUS ──────────────────────────────────────────────────────────────────
do_status() {
    echo "=== USB Gadget Status ==="
    echo ""

    # UDCs
    echo "UDCs:"
    if ls "${UDC_PATH}/" >/dev/null 2>&1; then
        for u in "${UDC_PATH}"/*; do echo "  $(basename "$u")"; done
    else
        echo "  (none)"
    fi
    echo ""

    # Modules
    echo "Relevant modules:"
    lsmod 2>/dev/null | grep -E "(dummy_hcd|hid_generic)" || echo "  (none)"
    echo ""

    # ConfigFS
    echo "Gadget configfs:"
    if [ -d "${CFG_PATH}" ]; then
        echo "  ${CFG_PATH}/"
        echo "  Configs:"
        for cfg in "${CFG_PATH}/configs/"*; do
            echo "    $(basename "$cfg") → UDC: $(cat "${CFG_PATH}/UDC" 2>/dev/null || echo '??')"
            echo "    Functions:"
            for func in "${CFG_PATH}/functions/"*; do
                link="${CFG_PATH}/configs/$(basename "$cfg")/$(basename "$func")"
                [ -L "$link" ] && echo "      ✓ $(basename "$func")" || echo "      ✗ $(basename "$func")"
            done
        done
    else
        echo "  (inactive)"
    fi
    echo ""

    # HID devices
    echo "HID devices:"
    local hidraw_device
    local found_hidraw=false
    for hidraw_device in /dev/hidraw*; do
        [ -e "${hidraw_device}" ] || continue
        ls -l "${hidraw_device}"
        found_hidraw=true
    done
    ${found_hidraw} || echo "  (none)"
    echo ""

    echo "F2Do HID endpoints:"
    local hidg_device
    hidg_device=$(find_f2do_hidg_device || true)
    hidraw_device=$(find_f2do_hidraw_device || true)
    if [ -n "${hidg_device}" ] && [ -e "${hidg_device}" ]; then
        stat -c '  %A %U:%G %n' "${hidg_device}"
    else
        echo "  gadget side: (not found)"
    fi
    if [ -n "${hidraw_device}" ] && [ -e "${hidraw_device}" ]; then
        stat -c '  %A %U:%G %n' "${hidraw_device}"
    elif [ -n "${hidraw_device}" ]; then
        echo "  host side: ${hidraw_device} (device node missing)"
    else
        echo "  host side: (not found)"
    fi
}

# ── Main ────────────────────────────────────────────────────────────────────
cmd="${1:-}"
arg2="${2:-}"

case "${cmd}" in
    up)
        [ -n "${arg2}" ] || { die "Usage: $0 up <binary_report_desc_file>"; }
        do_setup "${arg2}"
        ;;
    down)
        do_teardown
        ;;
    status)
        do_status
        ;;
    *)
        die "Usage: $0 [up <desc_file>|down|status]"
        ;;
esac
