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

    # Make /dev/hidg0 accessible to the user who ran sudo
    if [ -n "${SUDO_USER:-}" ]; then
        local dev_major_minor
        dev_major_minor=$(cat "${CFG_PATH}/functions/hid.usb0/dev" 2>/dev/null)
        if [ -n "${dev_major_minor}" ]; then
            local hidg_dev="/dev/hidg${dev_major_minor##*:}"
            if [ -e "${hidg_dev}" ]; then
                chown "${SUDO_USER}:${SUDO_USER}" "${hidg_dev}" 2>/dev/null || \
                    chmod 666 "${hidg_dev}" 2>/dev/null || true
                info "Made ${hidg_dev} accessible to ${SUDO_USER}."
            fi
        fi
    fi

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
    ls /dev/hidraw* 2>/dev/null || echo "  (none)"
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
