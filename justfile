set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

shell:
    nix develop .#default

lint:
    nix develop .#default --command golangci-lint run

test:
    nix develop .#default --command go test ./... -skip '^TestWeblog$'
    nix develop .#default --command go test -tags armorytest ./cmd/f2do_armory

# Run all fuzz targets concurrently, sharing eight workers in total.
fuzz duration="1h":
    nix develop --command bash scripts/fuzz '{{duration}}'

dummy-hcd action="status":
    if [[ "{{action}}" == "up" ]]; then sudo ./setup_dummy_hcd.sh up ./fido2_descriptor; else sudo ./setup_dummy_hcd.sh "{{action}}"; fi

demo:
    ./run_chromium_vnc.sh

demo-web:
    nix develop .#default --command go run ./cmd/f2demo

tamago-elf medium="microsd":
    raw_medium="{{medium}}"; medium="${raw_medium#medium=}"; if [[ "$medium" != "microsd" && "$medium" != "emmc" ]]; then echo "medium must be microsd or emmc" >&2; exit 1; fi; nix develop .#default --command bash -eu -o pipefail -c 'bash scripts/tamago-cert; mkdir -p build; GOOS=tamago GOOSPKG=github.com/usbarmory/tamago GOARCH=arm GOARM=7 CGO_ENABLED=0 "$TAMAGO" build -trimpath -buildvcs=false -tags "$1" -ldflags "-T 0x80010000 -R 0x1000" -o "build/f2do_armory-$1.elf" ./cmd/f2do_armory' -- "$medium"

tamago-image medium="microsd":
    raw_medium="{{medium}}"; medium="${raw_medium#medium=}"; if [[ "$medium" != "microsd" && "$medium" != "emmc" ]]; then echo "medium must be microsd or emmc" >&2; exit 1; fi; just tamago-elf medium="$medium"; nix develop .#default --command bash -eu -o pipefail -c 'elf="build/f2do_armory-$1.elf"; config="build/imximage.cfg"; module="$("$TAMAGO" env GOMODCACHE)/github.com/usbarmory/tamago@v1.27.1"; test -f "$module/board/usbarmory/mk2/imximage.cfg" || { echo "pinned TamaGo imximage.cfg is missing: $module/board/usbarmory/mk2/imximage.cfg" >&2; exit 1; }; rm -f "$config"; cp "$module/board/usbarmory/mk2/imximage.cfg" "$config"; chmod 0644 "$config"; bash scripts/tamago-image --elf "$elf" --config "$config" --bin "build/f2do_armory-$1.bin" --imx "build/f2do_armory-$1.imx"' -- "$medium"

tamago-build medium="microsd":
    raw_medium="{{medium}}"; medium="${raw_medium#medium=}"; just tamago-image medium="$medium"; bash scripts/tamago-build-info

# Install Linux USB permissions for the active local user (uses sudo).
tamago-udev-install:
    bash scripts/tamago-udev-install

tamago-load image medium="microsd":
    image_path="{{image}}"; image_path="${image_path#image=}"; if [[ -z "$image_path" ]]; then echo "image is required (for example: just tamago-load image=build/f2do_armory-microsd.imx)" >&2; exit 1; fi; if [[ ! -f "$image_path" ]]; then echo "image does not exist: $image_path" >&2; exit 1; fi; nix develop .#default --command armory-boot-usb -i "$image_path"

tamago-flash image device:
    image_path="{{image}}"; image_path="${image_path#image=}"; raw_device="{{device}}"; device="${raw_device#device=}"; if [[ -z "$image_path" || ! -f "$image_path" ]]; then echo "image must name an existing .imx file" >&2; exit 1; fi; if [[ -z "$device" || "$device" != /dev/* ]]; then echo "device must be an explicit /dev/... path" >&2; exit 1; fi; if [[ ! -b "$device" ]]; then echo "not a block device: $device" >&2; exit 1; fi; echo "WARNING: this destroys existing contents on $device"; echo "The image will be written at 512-byte sector offset 2: $image_path"; read -r -p "Type FLASH $device to continue: " confirmation; if [[ "$confirmation" != "FLASH $device" ]]; then echo "flash cancelled" >&2; exit 1; fi; case "$(uname -s)" in Linux) sudo dd if="$image_path" of="$device" bs=512 seek=2 conv=fsync status=progress ;; Darwin) sudo dd if="$image_path" of="$device" bs=512 seek=2 ;; *) echo "tamago-flash supports Linux and macOS hosts only" >&2; exit 1 ;; esac

present:
    nix develop .#default --command bash -c 'cd talk && go run github.com/soypat/go-presentx@v1.1.0 -notes -play=false'
