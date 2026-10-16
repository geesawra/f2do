# Tamago port plan

This document describes the proposed USB Armory Mk II port of the CTAP2.1
authenticator. It is intentionally a port plan, not a claim that the target
firmware already builds or runs.

## Rule for the port

Keep `ctaphid`, `authenticator`, and their protocol tests portable. The target
application should provide board services and connect them to the existing
core:

```text
Armory DCP + storage
    -> safe.Safe implementation
    -> authenticator.Authenticator
    -> ctaphid.Arbitrator
    -> HID endpoint adapter
    -> Tamago USB controller
```

The Linux `dummy_hcd` process and the Armory firmware are two device adapters
around that same path. No Linux filesystem, syscall, HTTP, signal, or
`dummy_hcd` assumption should cross into the protocol packages.

## What to port from `fidati`

`fidati` is a useful hardware reference, but it implements U2F rather than
this project's CTAP2.1 profile. Port the hardware integration patterns, not
the old protocol or credential model.

| `fidati` source | Port or reuse | Notes |
| --- | --- | --- |
| [`usb.go`](https://github.com/gsora/fidati/blob/master/usb.go) | Port the USB descriptor and HID class setup shape | Revalidate endpoint sizes, descriptors, and class requests against the current 64-byte CTAPHID report and the pinned TamaGo API. |
| [`firmware/usb.go`](https://github.com/gsora/fidati/blob/master/firmware/usb.go) | Port board USB startup and endpoint wiring | Replace `u2fhid.Handler` with an adapter that queues reports from `ctaphid.Arbitrator`. |
| [`firmware/main.go`](https://github.com/gsora/fidati/blob/master/firmware/main.go) | Port the minimal Armory/TamaGo bootstrap | Keep board import, native-hardware checks, optional reset handling, and the non-returning USB start in a target command. |
| [`firmware/sd.go`](https://github.com/gsora/fidati/blob/master/firmware/sd.go) | Reuse only the raw block-device access pattern | The old single-counter format is insufficient for PIN state, credential metadata, keys, and reset state. Do not copy its layout or offsets without a storage design. |
| [`internal/flog`](https://github.com/gsora/fidati/tree/master/internal/flog) | Do not port it | Use the existing `zap` logging path for the core and target; TamaGo's transparent console integration should handle output like the standard `log` package. |

## What not to port

- [`u2fhid`](https://github.com/gsora/fidati/tree/master/u2fhid): it is the
  previous U2F HID state machine. The current `ctaphid` package is the source
  of truth for CTAPHID framing, CBOR dispatch, and error handling.
- [`u2ftoken`](https://github.com/gsora/fidati/tree/master/u2ftoken): it
  implements CTAP1/U2F commands, which are explicitly out of scope here.
- [`keyring`](https://github.com/gsora/fidati/tree/master/keyring): its
  deterministic U2F key derivation and key-handle format do not provide the
  discoverable credential metadata and PIN-backed Safe operations required by
  CTAP2.1.
- `fidati`'s checked-in attestation certificate/private key: it is not an
  acceptable device master secret or production key-protection mechanism.
  This project uses `none` attestation for the MVP.
- `cmd/fidati-linux`: it is a Linux configfs/libusbgx bridge, not target
  firmware. The existing `setup_dummy_hcd.sh` path remains the host-side
  adapter.

## Implementation order

The work should proceed bottom-up. Each milestone has a gate; USB work should
not begin until the Safe and key-derivation gates are complete.

| Milestone | Primary files | Exit condition |
| --- | --- | --- |
| M0: common Safe review | `safe/safe.go`, `safe/memory.go`, new portable Safe helper tests | Every `safe.Safe` operation has an Armory implementation strategy, or the common interface has been deliberately revised. Existing `safe.Memory` tests remain valid. |
| M1: DCP key source | target-constrained files in `safe`, portable derivation helpers and tests | DCP initializes, `SNVS.Available()` is checked, the unavailable-unique-key path logs a development warning, and credential derivation is deterministic and domain-separated. |
| M2: persistent Safe | target-constrained `safe/armory*.go`, small storage codec tests | The Safe loads and saves its state, derives the same credentials after restart, and preserves the existing Safe semantics without a second API. |
| M3: target Safe build | `cmd/f2do_armory` build probe, `justfile`, Nix/TamaGo command | The Safe-only target ELF builds with both `microsd` and `emmc` tags without USB imports in portable packages. |
| M4: target HID and tooling | target HID adapter, descriptor setup, Nix toolchain, image/load recipes | A physical target enumerates as the existing 64-byte FIDO HID device and passes CTAPHID packet exchange using the reproducible build/load workflow. |
| M5: end-to-end target | Armory command and hardware ceremony | `f2e2do` and the browser relying-party flow register and authenticate through the physical Armory. |
| M6: persistence validation | hardware test procedure and target logs | Reboot/power-cycle preserves credentials and counters; reset and PIN state clearing work; the selected medium is documented by the build tag. |

### 0. Establish a target build probe

Start with a target-only Safe build probe, before bringing up USB:

1. imports the USB Armory Mk II board package through the selected storage
   build tag;
2. references the `safe.NewArmory` constructor and the target `zap` path;
3. compiles the `safe` package and its cryptographic dependencies with the
   pinned `GOOS=tamago` toolchain; and
4. when run on the target, initializes the Safe without bringing up USB.

The repository's Nix shell packages TamaGo and the matching compiler for
Linux and Apple Silicon Darwin. The first target build should use the
existing `TAMAGO` and `GOOSPKG` environment variables, `GOOS=tamago`,
`GOARCH=arm`, `GOARM=7`, and `CGO_ENABLED=0`. The probe should be buildable
with either the `microsd` or `emmc` storage tag. Image packaging (`.imx`) is a
later step.

This probe is important because the target build must decide, with evidence,
whether the current standard-library crypto, CBOR, COSE, and logging
dependencies work under TamaGo. Do not replace a dependency or add a new one
only to hide a compatibility failure.

### M0 result: retain the common Safe interface

The current `safe.Safe` method signatures are sufficient for the Armory
implementation; no method-signature change is required before proceeding.

- `PINState`, `SetPIN`, `AuthenticatePIN`, `InvalidatePINToken`, and
  `AuthorizePINToken` can use the same PIN and token semantics with state
  loaded from the fixed record and tokens kept in RAM.
- `CreateCredential`, `FindCredential`, and
  `FindDiscoverableCredential` can persist and return the existing credential
  metadata. The Armory implementation can reject metadata that does not fit
  the fixed record with `ErrInvalidCredential`.
- `IncrementSignatureCounter` can update the persisted counter before returning
  it.
- `Sign` is compatible with transiently derived ES256 private scalars and
  software ECDSA signing; private keys remain behind the Safe boundary.
- `Reset` can clear the fixed record and in-memory token/key state.

The interface contains no filesystem, Linux, CAAM, or USB types. If a later
Armory implementation invalidates one of these assumptions, stop at that
operation and report the exact common-interface change before proceeding.

The finite-storage error contract uses the exported `safe.ErrStorageFull`
sentinel when the four credential records have no available slot, and the
authenticator maps it to CTAP `KEY_STORE_FULL`. Distinct user IDs for one RP
occupy separate records; creating again for the same RP and user ID replaces
that account's credential. Credential creation order is persisted so
multi-account assertions can enumerate newest first. Record version 3 reads
version-2 records and adds a zero creation order for their legacy credentials.

### 1. Review the Safe boundary and derive keys with DCP

Keep the `safe.Safe` interface unchanged. The target implementation should be
new files in the existing `safe` package, not a second package or a second
Safe API. The current interface already keeps private keys behind `Sign`,
provides atomic counter and reset operations, and does not require filesystem
or Linux types.

Before implementing the backend, review every method against the Armory
constraints. If DCP or persistent storage exposes a real mismatch, iterate on
the common Safe interface deliberately before continuing up the stack. Do not
paper over an interface problem with an Armory-only credential model.

If an operation cannot be implemented correctly with the common interface,
stop the implementation at this milestone and report the required interface
change before proceeding.

The first code in this milestone should be portable derivation logic and tests,
followed by the thin target-specific DCP calls. This keeps scalar mapping,
domain separation, and credential identity testable without executing
board-register code on the host.

The Armory Mk II key root should come from the i.MX6 DCP, not CAAM:

- initialize the board's `imx6ul.DCP`;
- use the DCP unique-key path when `imx6ul.SNVS.Available()` is true;
- log a clear target-console warning when only the DCP non-unique test key is
  available, but continue for this development/toy target;
- derive domain-separated material from `DCP.DeriveKey`; and
- use the derived material for credential-key derivation;

The recommended credential strategy is to retain only credential metadata and
the random credential ID on storage, and derive the ES256 private scalar from
the DCP-backed root and that ID when needed. This carries forward the useful
idea from `fidati/keyring` without importing its U2F key-handle format or
checked-in master secret. `safe.Safe` still exposes only the public credential
and `Sign`; the derived private scalar is transient implementation state.

DCP is an AES/SHA accelerator rather than an ECDSA signer. ECDSA signing can
remain in the existing Go implementation over a transiently derived private
key. If the target compiler or the security requirements show that this is
not acceptable, stop and revise the common Safe signing boundary before
proceeding.

### 2. Implement Armory Safe storage in the existing `safe` package

Add the Armory implementation directly to `safe`, for example in
target-constrained `armory*.go` files. The target firmware will construct it
through a constructor in `safe` and pass it to the unchanged authenticator
after the storage layout is selected.

Select the backing medium at compile time:

- `-tags microsd` selects `usbarmory.SD`;
- `-tags emmc` selects `usbarmory.MMC`; and
- the build should reject a target build with neither tag or with both tags.

Both board objects expose the same raw block API, so there is no runtime
medium-selection abstraction and no need to maintain two storage
implementations. The build-tag files select only the board object; the shared
Safe logic and record format remain the same for both media.

The target implementation should keep its state machine and storage codec
separate inside the existing package. A private test seam for block reads and
writes is acceptable, but it must not become a second public Safe interface.

The persistent backend must cover:

- PIN hash, configured state, retries, and permanent/temporary blocking state;
- credential IDs, RP IDs, user metadata, and reproducible public keys;
- DCP-derived credential keys without persisting private-key material;
- the atomic signature counter;
- token state that should remain ephemeral rather than being persisted; and
- destructive reset.

For this MVP/toy, use one small, versioned fixed-size record in a reserved
region. Include a magic value, format version, payload length, and checksum;
reject a missing or corrupt record rather than adding a journal or recovery
scheme. The record starts at the first 512-byte card LBA at or after 50 MB.
The caller supplies this constant to `safe.NewArmory`:

```text
const armoryRecordLBA = ceil(50,000,000 / 512) = 97,657
```

This is a hard layout rule for both media. The target must keep the firmware
image below that offset and leave the fixed record region unallocated by any
filesystem.

For this MVP/toy, the fixed record checksum is sufficient; do not add a
journal, rollback scheme, or additional encryption layer unless the target
requires it. The DCP-derived root must never be replaced by a fixed or
checked-in development secret.

### 3. Isolate remaining platform services

After the Safe implementation is viable, verify the remaining target services:

- entropy for credential IDs, PIN/UV agreement keys, IVs, and signatures;
- time for PIN/UV token expiry and the timed MVP presence implementation;
- target-console logging through the existing `zap` path; and
- no target imports in `ctaphid` or `authenticator`.

If a service does not work or is too costly on target, introduce the smallest
injectable boundary needed. TamaGo routes stdout and stderr to UART2, so the
existing `zap` logger needs no custom UART sink. On Mk II beta and gamma
boards, `main` calls
[`mk2.DetectDebugAccessory`](https://pkg.go.dev/github.com/usbarmory/tamago/board/usbarmory/mk2#DetectDebugAccessory)
before startup logging and waits up to 500 ms for the Type-C controller to
route UART2 to the accessory. An absent accessory does not block startup.

Connect the accessory before loading firmware, set its jumper to UART, and
open FTDI channel C (the third interface, typically `/dev/ttyUSB2` on Linux):

```sh
picocom -b 115200 -eb /dev/ttyUSB2 --imap lfcrlf
```

The target also runs `net/http` over a pure-Go gVisor TCP/IP stack, connected
to a CDC-ECM Ethernet function on the same USB device as FIDO HID. This follows
the network stack used by the
[TamaGo network example](https://github.com/usbarmory/tamago-example/tree/master/network).
HTTP remains in the target command and reusable demo/viewer packages; the
authenticator and CTAPHID core have no network dependency. Linux process
behavior and `pprof` remain outside the firmware.

UART and `lib/weblog` receive the same zap events, including boot messages and
CTAPHID transaction logs. The browser stream replays the latest 128 records,
allows four viewers, and gives each a bounded 64-record live queue. A missing
or slow viewer never blocks the authenticator. The viewer retains 1,000 lines,
appends new entries at the bottom, and scrolls only when already at the bottom.

### 4. Build the target HID adapter

Adapt the `fidati` USB setup to the current TamaGo USB API:

- create the Armory device, configuration, HID interface, class descriptor,
  and interrupt IN/OUT endpoints;
- serve the report descriptor and required HID class requests;
- preserve the existing 64-byte HID report and CTAPHID packet format;
- pass OUT reports into `ctaphid.Arbitrator.Process`;
- queue every response report for the IN endpoint; and
- keep the endpoint callback and queue code target-specific.

The TamaGo endpoint API calls an OUT callback with received data and polls an
IN callback for data to transmit. The adapter therefore needs a small,
bounded, concurrency-safe response queue. It must not make the protocol core
know about DMA buffers or endpoint polling.

The initial target can retain the MVP's implicit user presence behavior. It
must not introduce board I/O into `authenticator`.
Chrome's CTAP2.1 `authenticatorSelection` (`0x0b`) uses the same presence source
and returns a success status without a CBOR body. Its handler follows CTAP2.1
section 6.9; the linked CTAP2.2 review draft specifies the same selection
behavior.

TamaGo v1.27.1 starts OUT endpoints with a nil receive buffer, which its USB
driver expands to 20 KiB. The Armory OUT endpoint uses a 512-byte high-speed
USB packet size, as in `fidati`, so each 64-byte HID report is a short USB
packet and completes that initial transfer. The receive callback then supplies
its fixed 64-byte buffer for subsequent transfers. HID reports and CTAPHID
packets remain 64 bytes; the shared `io.Reader` parsers are unchanged. This
endpoint configuration requires a high-speed USB connection.

### 5. Add the Armory firmware command

Create a target-specific command, likely `cmd/f2do_armory`, that:

1. imports the USB Armory Mk II board package for TamaGo initialization;
2. initializes or detects the selected block device;
3. opens the Armory implementation in `safe`;
4. constructs the authenticator and CTAPHID arbitrator;
5. configures the USB HID device and endpoint adapter; and
6. enters TamaGo's non-returning USB device loop.

Board diagnostics such as UART reset commands, panic reporting, and CPU setup
belong here. They should be optional and must not affect CTAP wire behavior.

The target lights both LEDs immediately on entry to `main`. Its outermost
deferred recovery prints the panic and stack trace to the console and
alternates the white and blue LEDs every 250 ms. Startup errors panic so they
use the same indicator. This recovery covers panics on the main goroutine;
runtime or package initialization failures before `main` cannot reach it.

### Device web demo

The composite device exposes HID interface 0, CDC-ECM control interface 1,
and CDC-ECM data interface 2. Ethernet uses separate bulk endpoints and a
notification endpoint. The USB adapter passes bounded complete Ethernet
frames to gVisor; the HID adapter retains its 64-byte reports and `io.Reader`
parsers. The device address is `10.0.0.1/24`, and its MAC is
`1a:55:89:a2:69:41`.

The device serves the browser demo and its relying-party API at
`https://f2do.local/`, the log viewer at `/logs`, and its event stream at
`/logs/events`. Both pages work without Internet access: HTML, JavaScript,
Bootstrap CSS, and the font are embedded. `internal/demo` is also used by the
native `cmd/f2demo` command, so account selection and WebAuthn verification
follow the same code on both targets.

WebAuthn requires a secure context and a domain RP ID; IP addresses cannot be
RP IDs. The device uses RP ID `f2do.local` and origin `https://f2do.local`.
Existing `localhost` credentials belong to a different RP. The first device
demo registration creates a credential for `f2do.local` without modifying
those credentials.

The existing firmware build invokes [mkcert](https://github.com/FiloSottile/mkcert),
installs its local CA in the build host's trust store, and generates an ECDSA
leaf pair for `f2do.local`. macOS may ask for a sudo password during the
one-time trust installation. The ignored `cmd/f2do_armory/tls/` directory holds
only the leaf certificate and key, embedded with `go:embed`; mkcert's CA key
stays in its host-side CA directory. The build never embeds that CA key.

Configure the host's USB Ethernet interface with static address `10.0.0.2/24`
and no gateway or DNS server, preserving its ordinary Internet connection.
The device advertises `f2do.local` over mDNS. A host must support CDC-ECM and
mDNS; macOS supplies both. Linux hosts need an mDNS resolver enabled. There
is no DHCP server.

Build and load through the existing commands, then open the device URL:

```sh
just tamago-build medium=microsd
just tamago-load image=build/f2do_armory-microsd.imx
```

Use `medium=emmc` and the corresponding image for eMMC. No host demo server,
proxy, or additional runtime target is needed. The build prints the expected
static network configuration and both URLs. Port 80 redirects to the
canonical HTTPS hostname. On macOS, identify the USB Ethernet interface with
`networksetup -listallhardwareports`, then configure it:

```sh
sudo ifconfig enX inet 10.0.0.2 netmask 255.255.255.0 up
```

Replace `enX` with the USB interface. On Linux, use:

```sh
sudo ip address replace 10.0.0.2/24 dev <interface>
sudo ip link set <interface> up
```

The demo's public relying-party records and account names live in a separate
16 KiB versioned, checksummed raw-card record beginning at the first LBA at or
after 51 MB (`99,610`). Safe storage remains at 50 MB. Sessions and outstanding
challenges are ephemeral. The same compile-time `microsd` or `emmc` selection
chooses both records' medium. Keep these reserved regions outside filesystems.
As with the Safe MVP record, a corrupt demo record is reported rather than
silently discarded.

Host tests use two gVisor peers to exercise actual ARP, IPv4, TCP, TLS, page
assets, relying-party options, and SSE through the ECM callbacks while CTAPHID
continues to respond. Separate tests cover mDNS, record corruption, and
login after restarting the relying party. Physical HID plus HTTP live logs
have been confirmed on macOS; direct HTTPS and hostname discovery still
need hardware confirmation.

### 6. Add reproducible build, image, and flash tooling

The Nix flake must provide a complete Linux target shell containing the pinned
TamaGo compiler and framework, ARM cross-binutils for `objcopy`, U-Boot tools
for `mkimage`, `just`, `usbutils`, and the official `armory-boot-usb` SDP
loader. The shell should export the existing `TAMAGO`, `GOOSPKG`, and target
environment variables, with `GOTOOLCHAIN=local` to prevent an unpinned Go
toolchain download. Darwin hosts retain the compiler and loader tools where
available and use the Docker packager for `.imx` generation.

Pin `armory-boot-usb` to a fixed upstream revision and module hash if the
selected nixpkgs revision does not already package it. Keep the complete
target shell Linux-first; the modified TamaGo compiler and USB SDP workflow
must not be represented as available on unsupported hosts.

The canonical `.imx` packager is a pinned Alpine Docker image. It receives the
host-built ELF and the pinned Armory `imximage.cfg`, runs
`arm-none-eabi-objcopy` and `mkimage`, and writes the resulting `.bin` and
`.imx` files into the host `build/` directory. The container never receives
USB or block-device access.
The container installs ARM cross-binutils on every host architecture; native
x86 binutils cannot convert the ARM ELF.
If Docker is unavailable, the recipes may fall back to host packaging only
when both required tools are present, with an explicit warning.

Add separate `just` targets for:

```text
just tamago-elf medium=microsd
just tamago-image medium=microsd
just tamago-build medium=microsd
just tamago-udev-install
just tamago-load image=build/f2do_armory-microsd.imx
just tamago-flash image=build/f2do_armory-microsd.imx device=/dev/...
```

The `microsd` and `emmc` values select the existing build tags. Image
generation must be deterministic, use the pinned Armory Mk II `imximage.cfg`,
and produce the ELF, flat binary, and `.imx` artifacts under the ignored
`build/` directory rather than in the tracked source tree.

ELF conversion follows the ARM recipe in the
[TamaGo example Makefile](https://github.com/usbarmory/tamago-example/blob/master/Makefile).
The image must retain `.go.type`, `.go.func`, and `.go.fipsinfo` alongside the
other allocated Go sections. Omitting these Go 1.27 metadata sections leaves
zeroed holes in the flat image and can prevent the runtime from reaching
`main`. The rebuilt microSD image was checked against every allocated ELF
section except ELF notes, including the zeroed BSS, and its IVT entry matches
the ELF entry. Boot beyond the blank SDP USB device has been confirmed on
physical hardware.

`tamago-load` must use `armory-boot-usb` for non-destructive SDP execution.
On Linux, run `just tamago-udev-install` once, then unplug and reconnect the
Armory in SDP mode before loading. The target uses `sudo` to install
[`udev/70-f2do-armory.rules`](udev/70-f2do-armory.rules) into
`/etc/udev/rules.d` and reload udev. The rules grant the active local login
session access to the USB and hidraw nodes for the Mk II's `15a2:007d` and
`15a2:0080` SDP devices. They require a session manager that handles the
`uaccess` tag, such as systemd-logind; an SSH-only session needs root access.
See the pinned [loader's Linux permissions documentation](https://github.com/usbarmory/armory-boot/blob/2c26f96024c6fe9b7994b4ca8360f908aca45d24/cmd/armory-boot-usb/README.md#permissions).

`tamago-flash` is a separate, interactive, destructive operation: it requires
an explicit device, prints the target, refuses an empty/default device, warns
that existing media contents will be destroyed, and requires confirmation.
Neither flashing nor signing may run as part of a Nix derivation. HAB keys and
secure-boot signing remain outside the default development workflow.

No private keys, credential databases, generated images, or board-specific
secrets should enter the repository.

### 7. Validate on hardware

Validation should proceed in this order:

1. target compiler build;
2. USB enumeration and HID descriptor inspection;
3. actual CTAPHID `INIT`, `CBOR`, and response fragmentation;
4. `f2e2do` registration/login against the physical device;
5. browser registration/login through the same relying party;
6. reboot/power-cycle persistence of credentials and counters; and
7. reset, retry, and malformed-request behavior.

The final criterion is that the same CTAP2.1 core and call path are used on
Linux and TamaGo, with only the Safe, USB, console, clock, and entropy
adapters differing.

## Decisions now resolved

1. **Backing medium:** select `microsd` or `emmc` with a build tag. Both
   variants use the same Armory Safe implementation and raw block API.
2. **Hardware root:** use the i.MX6 DCP unique-key path, gated on
   `SNVS.Available()`. CAAM is not part of this design.
3. **MVP presence behavior:** retain implicit presence for the first target
   image, with no physical button dependency.

## Remaining hardware confirmation

For production deployment, confirm that the intended board image boots with a
provisioned unique OTPMK and that `SNVS.Available()` is true. The development
board is allowed to run without that prerequisite: DCP key derivation falls
back to a non-unique test key, the target must log a prominent
development-only warning, and the persistent Safe should still initialize.
