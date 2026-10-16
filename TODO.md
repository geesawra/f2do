# f2do implementation checklist

This is the project’s canonical implementation-status checklist. Keep the
CTAP2.1 core and Tamago adaptation tracks separate. Mark an item complete only
when the implementation and relevant tests exist.

## Implemented groundwork

- [x] Define the repository’s CTAPHID packet sizes and basic packet formats.
- [x] Parse fixed-size CTAPHID initialization and continuation packets.
- [x] Assemble single- and multi-packet transactions.
- [x] Fragment responses into fixed-size CTAPHID packets.
- [x] Provide basic channel allocation through `CTAPHID_INIT`.
- [x] Provide initial CTAPHID command constants and arbitration scaffolding.
- [x] Define the initial `safe.Safe` PIN/reset contract.
- [x] Provide a concurrent in-memory `safe.Memory` implementation as a
  preliminary test backend.
- [x] Provide initial CTAP2 command dispatch for GetInfo, MakeCredential, and
  Reset.
- [x] Provide the Linux `dummy_hcd` USB HID gadget setup script and process
  harness.
- [ ] Add `just demo-web` to run the browser relying party natively on macOS
  and Linux; verify native startup and HTTP endpoints.
- [x] Add initial unit tests for APDU parsing, CTAPHID framing/transactions,
  and the generic set/map helpers.

## `f2e2do` unattended testbed — prerequisite

- [x] Add `cmd/f2e2do` as an unattended relying-party and platform-client
  program using the proposed Go passkey package.
- [x] Drive registration and login over the host-side HID device, including
  client-data construction, PIN authorization, CTAP2 requests, and WebAuthn
  response verification.
- [ ] Use `f2e2do` as the primary tool for steering CTAP2.1 implementation and
  debugging interoperability bugs before relying on a browser.
- [x] Exercise ClientPIN through `f2e2do`'s platform PIN client and an
  in-process CTAPHID transport.

## CTAP2.1 core — priority

### 1. Freeze the protocol profile — `authenticatorGetInfo` (`0x04`)

- [x] Freeze the selected CTAP2.1 profile and PIN/UV protocol.
- [x] Make `authenticatorGetInfo` advertise only implemented capabilities.

### 2. Establish the Safe boundary

- [x] Complete the Safe interfaces for PIN state, tokens, credentials,
  signing, counters, and reset.
- [x] Fix and test the in-memory Safe implementation, including the current
  PIN-state semantics and input-memory handling.

### 3. Implement PIN/UV negotiation — `authenticatorClientPIN` (`0x06`)

- [x] Implement the selected CTAP2.1 `authenticatorClientPIN` flow.
- [x] Test key agreement, PIN setup, retries, token permissions, RP binding,
  expiry, and invalid authorization.

### 4. Implement passkey registration — `authenticatorMakeCredential` (`0x01`)

- [x] Implement `authenticatorMakeCredential` for ES256 discoverable
  credentials with `none` attestation.
- [x] Support multiple discoverable credentials per RP up to backend capacity,
  replacing only the same RP and user-ID pair.

### 5. Implement passkey authentication — `authenticatorGetAssertion` (`0x02`)

- [x] Implement `authenticatorGetAssertion` with RP lookup, PIN
  authorization, signing, flags, and counters.
- [x] Return the matching credential count and implement
  `authenticatorGetNextAssertion` for multi-account discoverable assertions.

### 6. Implement reset and state clearing — `authenticatorReset` (`0x07`)

- [x] Implement `authenticatorReset` and complete state clearing.

### 7. Complete CTAPHID integration — `INIT`, `CBOR`, `KEEPALIVE`, `CANCEL`

- [x] Complete the CTAPHID path required by the browser E2E flow, including
  timeout, cancellation, concurrency, and CTAPHID/CTAP2 error separation.
- [x] Implement and test CTAP2.1 `authenticatorSelection` (`0x0b`) for Chrome's
  security-key selection, using the existing MVP presence behavior.

### 8. Verify the vertical slice

- [x] Add protocol-vector, negative, fuzz, and signature-verification tests.
- [x] Strengthen CTAPHID fuzzing with malformed report streams, independent
  response checks, and PING/CBOR round trips; fix findings and run the targets.
- [x] Add `just fuzz` to discover and run fuzz targets concurrently within
  an eight-worker budget; verify failure and interrupt cleanup.
- [x] Demonstrate registration and login through Linux `dummy_hcd` with a
  real browser and relying party.

## Tamago adaptation — active track

The proposed port map and target architecture are documented in
[`TAMAGO.md`](TAMAGO.md).

- [x] Add an `aarch64-darwin` Nix development shell for host tests.
- [x] Identify and document the platform boundaries for USB, timers, entropy,
  storage, and logging.
- [x] Review the unchanged `safe.Safe` contract against the Armory
  implementation before adding target-specific code.
- [x] Add and map `safe.ErrStorageFull` for finite Armory Safe capacity.
- [x] Implement hardware-backed DCP key derivation in the `safe` package.
- [x] Add small portable derivation and storage codec tests.
- [x] Implement the Armory Mk II `safe.Safe` backend in the `safe` package,
  with `microsd` and `emmc` build-tag selections.
- [x] Add the Safe-only TamaGo build probe before bringing up USB.
- [x] Run the Safe-only TamaGo build for both `microsd` and `emmc` selections.
- [x] Add pinned Armory compiler, image, and flash tooling to the Nix flake.
- [x] Package the canonical `.imx` image step in the pinned Alpine Docker
  image, with host-tool fallback when Docker is unavailable.
- [x] Fix image packaging with ARM cross-binutils on Linux x86; verify the
  amd64 and arm64 containers against an ARM firmware ELF.
- [x] Add explicit `just` recipes for ELF/image generation, SDP loading, and
  guarded persistent-media flashing.
- [x] Add Linux udev rules and an install target for unprivileged SDP loading;
  verify the rules and installer.
- [x] Implement the Armory Mk II USB HID adapter and target command.
- [x] Configure the Armory OUT endpoint so a 64-byte report completes TamaGo's
  initial receive transfer; build both storage selections.
- [x] Confirm the first INIT responds on the corrected image after a fresh
  hardware boot.
- [ ] Confirm the first INIT responds after a USB endpoint restart.
- [x] Preserve Go 1.27 runtime metadata in the `.imx` image using TamaGo's
  documented ARM packaging recipe; rebuild and inspect the image.
- [x] Add both LEDs on entry to `main` and alternating LEDs on a recovered
  panic; compile both storage selections.
- [x] Confirm the corrected image boots beyond the blank SDP USB device on
  physical hardware.
- [x] Enable and wait for debug accessory detection before startup logging;
  rebuild the image and compile both storage selections.
- [x] Confirm UART2 logs through the debug accessory on physical hardware.
- [x] Build the same CTAP2.1 core against the Tamago adapters.
- [x] Add CDC-ECM Ethernet alongside HID for browser logs; test the composite
  descriptors and bounded frame callbacks, and build both storage selections.
- [x] Serve `lib/weblog` directly on the Armory with bounded, nonblocking log
  delivery, boot-log replay, and a viewer that works without Internet access.
- [x] Confirm simultaneous browser WebAuthn and live logs on physical hardware
  with macOS.
- [x] Append logs at the bottom and follow new entries only while the viewer
  is already at the bottom; verify pause/resume and bounded history.
- [x] Restrict named demo logins to the entered account and bind verification
  to that account; test other-account assertions and discoverable login.
- [x] Embed the reusable browser demo and relying-party API on the Armory at
  `/`, with the log viewer at `/logs` and fully local page assets.
- [x] Generate and embed a mkcert leaf pair for `https://f2do.local` in the
  existing firmware build, including one-time host CA trust installation.
- [x] Advertise `f2do.local` over mDNS on the static USB network and print
  the expected host network configuration from the existing build target.
- [x] Persist the demo's account and relying-party records across firmware
  boots, separately from authenticator Safe storage.
- [ ] Complete the interactive mkcert CA trust installation on the demo host;
  the build's macOS sudo prompt requires host authentication.
- [ ] Verify direct HTTPS registration/login on physical hardware, USB reset,
  and browser disconnect/reconnect on macOS and Linux.
- [ ] Verify that selected dependencies and crypto work with Tamago.
- [ ] Demonstrate that the protocol code and call paths remain substantially
  unchanged between Linux and Tamago.
- [ ] Validate the Tamago authenticator with a real browser and relying party.

## GoLab 2026 talk

- [x] Match the visible QR sizes and add more space above further reading
  on the final slide; verify rendering and repository QR decoding.
- [x] Format the final slide's further reading URLs as a bulleted list.
- [x] Reduce the final slide's QR image sizes and print complete repository,
  Bluesky, and reading URLs; verify fit and repository QR decoding.
- [x] Remove the backup slides and rewrite the ending around concrete
  lessons from f2do, with closing notes and verified content fit.
- [x] Add a repository QR code and the full plaintext URL to the final
  slide, and check that the QR code decodes to that URL.
- [x] Add the provided Bluesky QR image to the final slide without
  modifying it, alongside the repository QR code.
- [x] Make the fuzzing bug/fix example show matching dispatch and framing
  paths, with the PING seed and enough context to understand the flag;
  verify both slides fit.
- [x] Show the payload/error-report mix-up and its fix after the fuzzing
  slide, with concrete code and verified content fit.
- [x] Update the fuzzing slide and backup harness to match the stronger
  CTAPHID targets and verify rendering.
- [x] Revise the Present deck around the completed Linux and Armory token,
  concrete library and host-test evidence, a hardware-photo placeholder,
  and a conclusion after the demo; check rendering and content fit.
- [x] Show the Armory record encoding, block write, and state update in the
  counter comparison; check the revised slide's rendering.
- [x] Keep the shared counter interface signature visible on the comparison
  slide and distinguish the Armory persistence helper; check content fit.
- [x] Keep both CredentialStore method signatures visible in the comparison,
  show the differing operations and Armory helper steps, mark omitted checks,
  and verify fit.
- [x] Keep CTAP terminology in the FIDO2 section and make the
  `just lint` / `golangci-lint` / analyzer relationship explicit; verify fit.
- [x] Introduce TamaGo on the toolchain comparison slide and describe the
  earlier firmware target without naming the compiler.
- [x] Explain the optional `Idle(until)` hook at the runtime-contract intro
  and clock example; verify both slides fit.

## Post-MVP

- [ ] Add `authenticatorGetNextAssertion` for multiple applicable credentials.
- [ ] Add credential management if needed for the demonstration.
- [ ] Add `hmac-secret` only with complete credential-bound extension support.
- [x] Provide real-time target logs directly over USB Ethernet instead of a
  separate host-side `lib/weblog` bridge.

## Explicitly out of scope

- Biometrics and built-in user-verification modalities.
- CTAP1/U2F.
- Large blobs and related storage commands.
- Enterprise attestation.
