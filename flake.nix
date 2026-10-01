{
  description = "Development tools for f2do and its TamaGo target";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nixpkgs-go.url = "github:NixOS/nixpkgs/nixos-26.05";
    systems.url = "github:nix-systems/default";

    # The framework release is paired with tamago-go1.27.1.
    tamago = {
      url = "github:usbarmory/tamago/v1.27.1";
      flake = false;
    };

    tamago-go = {
      url = "github:usbarmory/tamago-go/tamago-go1.27.1";
      flake = false;
    };

    # Keep the SDP loader source independent from the target firmware source.
    armory-boot = {
      url = "github:usbarmory/armory-boot/2c26f96024c6fe9b7994b4ca8360f908aca45d24";
      flake = false;
    };
  };

  outputs = {
    self,
    nixpkgs,
    nixpkgs-go,
    systems,
    tamago,
    tamago-go,
    armory-boot,
  }:
    let
      linuxSystems = builtins.filter
        (system: nixpkgs.lib.hasSuffix "-linux" system)
        (import systems);
      # nixpkgs-unstable currently drops x86_64-darwin. Keep the host shell
      # available on Apple Silicon without making the whole flake fail while
      # evaluating an unsupported Darwin package set.
      darwinSystems = builtins.filter
        (system: system == "aarch64-darwin")
        (import systems);
      eachSystem = nixpkgs.lib.genAttrs (linuxSystems ++ darwinSystems);

      packagesFor = system:
        let
          isTargetHost = nixpkgs.lib.hasSuffix "-linux" system ||
            system == "aarch64-darwin";
          pkgs = import nixpkgs { inherit system; };
          goPkgs = import nixpkgs-go { inherit system; };
          goVersion = "1.27.1";

          # Keep Go on the explicit release even when nixpkgs-go has not yet
          # picked up the latest patch release.
          go = let
            patchedGo = goPkgs.go_1_27.overrideAttrs {
              version = goVersion;
              src = goPkgs.fetchurl {
                url = "https://dl.google.com/go/go${goVersion}.src.tar.gz";
                hash = "sha256-TkCKuuEm2Ra2FkYnGT8sVPDjyhMS1pO4bbRfhiqyOLE=";
              };
            };
          in
            assert pkgs.lib.assertMsg (patchedGo.version == goVersion)
              "nixpkgs-go must provide Go ${goVersion}, got ${patchedGo.version}";
            patchedGo;

          # The helper is built as a dependency so its build metadata contains
          # v1.27.1 instead of the local-module value (devel).
          tamagoCommand = pkgs.stdenv.mkDerivation {
            pname = "tamago";
            version = goVersion;
            src = tamago;
            nativeBuildInputs = [ go ];
            dontConfigure = true;
            buildPhase = ''
              export HOME="$TMPDIR"
              export GOBIN="$TMPDIR/bin"
              mkdir -p "$GOBIN"

              tamagoSource="$PWD"
              buildDir="$TMPDIR/tamago-build"
              mkdir -p "$buildDir"
              cd "$buildDir"
              go mod init example.com/tamago-flake
              go mod edit -require=github.com/usbarmory/tamago@v${goVersion}
              go mod edit -replace=github.com/usbarmory/tamago="$tamagoSource"
              go install github.com/usbarmory/tamago/cmd/tamago
            '';
            installPhase = ''
              mkdir -p "$out/bin"
              cp "$GOBIN/tamago" "$out/bin/tamago"
            '';
          };

          # Compile the modified Go distribution locally. This avoids relying
          # on TamaGo's prebuilt archives, which do not cover every host.
          tamagoGo = pkgs.stdenv.mkDerivation {
            pname = "tamago-go";
            version = goVersion;
            src = tamago-go;
            nativeBuildInputs = [ go ];
            dontConfigure = true;
            postPatch = ''
              patchShebangs src/make.bash
            '';
            buildPhase = ''
              # Nix installs the Go distribution below share/go, while the
              # go wrapper itself lives directly under the package output.
              export GOROOT_BOOTSTRAP="${go}/share/go"
              export HOME="$TMPDIR"
              cd src
              ./make.bash
              cd ..
            '';
            installPhase = ''
              mkdir -p "$out"
              cp -a ./. "$out/"
            '';
          };
          # Build the official USB armory SDP loader from its pinned source.
          # The loader is a host utility, not part of the target firmware.
          armoryBootUSB = (pkgs.buildGoModule.override { go = go; }) {
            pname = "armory-boot-usb";
            version = "2026-09-03";
            src = armory-boot;
            vendorHash = "sha256-TNZoALxqot4ZgdRcO/XmEx5V6kmODO6x5bzH7kHEDN4=";
            subPackages = [ "cmd/armory-boot-usb" ];
            ldflags = [ "-s" "-w" ];
          };

          targetPackages = if isTargetHost then {
            tamago = tamagoCommand;
            tamago-go = tamagoGo;
            armory-boot-usb = armoryBootUSB;
          } else {};
        in
        {
          default = go;
          go_1_27 = go;
        } // targetPackages;
    in
    {
      packages = eachSystem packagesFor;

      devShells = eachSystem (system:
        let
          isTargetHost = nixpkgs.lib.hasSuffix "-linux" system ||
            system == "aarch64-darwin";
          pkgs = import nixpkgs { inherit system; };
          tools = self.packages.${system};
          targetTools = [
            tools.tamago
            tools.tamago-go
            tools.armory-boot-usb
            pkgs.pkgsCross.arm-embedded.binutils
            pkgs.usbutils
          ] ++ nixpkgs.lib.optionals (nixpkgs.lib.hasSuffix "-linux" system) [
            pkgs.ubootTools
          ];
        in
        {
          default = pkgs.mkShell {
            packages = [
              tools.go_1_27
              pkgs.git
              pkgs.just
              pkgs.golangci-lint
              pkgs.gotools
              pkgs.mkcert
            ] ++ nixpkgs.lib.optionals isTargetHost targetTools;

            GOTOOLCHAIN = "local";

            shellHook = ''
              export PATH="${tools.go_1_27}/bin:$PATH"
              export GOTOOLCHAIN=local
            '' + nixpkgs.lib.optionalString isTargetHost ''
              export TAMAGO="${tools.tamago-go}/bin/go"
              export GOOSPKG="github.com/usbarmory/tamago"
            '';
          };
        });
    };
}
