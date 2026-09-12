set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

shell:
    nix develop .#default

lint:
    nix develop .#default --command golangci-lint run

test:
    nix develop .#default --command go test ./... -skip '^TestWeblog$'
