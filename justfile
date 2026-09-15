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
