set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

shell:
    nix develop .#default

lint:
    nix develop .#default --command golangci-lint run

test:
    nix develop .#default --command go test ./... -skip '^TestWeblog$'

dummy-hcd action="status":
    if [[ "{{action}}" == "up" ]]; then sudo ./setup_dummy_hcd.sh up ./fido2_descriptor; else sudo ./setup_dummy_hcd.sh "{{action}}"; fi

demo:
    ./run_chromium_vnc.sh

tamago-build medium:
    raw_medium="{{medium}}"; medium="${raw_medium#medium=}"; if [[ "$medium" != "microsd" && "$medium" != "emmc" ]]; then echo "medium must be microsd or emmc" >&2; exit 1; fi; if [[ -z "${TAMAGO:-}" ]]; then echo "TamaGo target builds require the Nix development shell" >&2; exit 1; fi; nix develop .#default --command bash -c 'GOOS=tamago GOOSPKG=github.com/usbarmory/tamago GOARCH=arm GOARM=7 CGO_ENABLED=0 "$TAMAGO" build -tags "$1" -ldflags "-T 0x80010000 -R 0x1000" -o "f2do_armory-$1" ./cmd/f2do_armory' -- "$medium"
