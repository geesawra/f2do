# AGENT.md

## Project purpose

`f2do` is an experimental Go implementation of a FIDO2/CTAP authenticator.
The final deployment target is a USB Armory Mk II, compiled with the Tamago
compiler. Linux `dummy_hcd` is a development and local integration-test
backend, not the production device architecture.

The authoritative source for protocol and authenticator behavior is the FIDO
Alliance CTAP specification linked below. Treat its normative requirements as
the be-all and end-all of implementation details. Do not invent wire formats,
status codes, feature semantics, security behavior, or capability rules from
memory or from another implementation without checking the specification.

Reference:

<https://fidoalliance.org/specs/fido-v2.2-rd-20230321/fido-client-to-authenticator-protocol-v2.2-rd-20230321.html>

The linked document is the March 21, 2023 CTAP v2.2 Review Draft. It links to
the CTAP v2.1 Proposed Standard as a previous version. When a task explicitly
targets CTAP 2.1, compare both versions and document any intentional version
choice; do not silently treat the review draft as identical to the final 2.1
standard.

## MVP scope

The MVP demonstrates PIN-backed, discoverable passkeys over CTAP2 and USB HID.
User presence is implicit as documented below.

The following are explicitly out of scope for the MVP:

- Biometrics and built-in user-verification modalities.
- CTAP1/U2F.
- Large blobs and related storage commands.
- Enterprise attestation.

Prefer the leanest protocol profile that supports the selected end-to-end
client. In particular, target CTAP2.1-only behavior where the specification
and test client allow it. Do not implement or advertise CTAP2.0 compatibility,
legacy behavior, or superseded subcommands solely for compatibility. Add such
support only when a concrete end-to-end target requires it.

Do not implement or advertise these capabilities unless the project scope is
explicitly changed.

## Work tracking and priorities

`TODO.md` is the canonical implementation-status checklist. Agents MUST keep
it current when work is started, completed, deferred, or blocked. An item may
be marked complete only when the relevant implementation and tests exist.

The CTAP2.1 core track has precedence over the Tamago adaptation track. Agents
MUST finish and test portable CTAP2.1 behavior before taking on
Tamago-specific integration work, unless the user explicitly changes that
priority. The two tracks MUST remain separately identifiable in `TODO.md`.

Agents SHOULD use subagents when delegation is likely to improve the result.
This includes both implementation work that can be split into independent
pieces and verification work that benefits from an independent review, test
pass, specification check, or interoperability investigation. The primary
agent remains responsible for integrating the work, resolving conflicting
advice, and checking the final result against the repository and user goals.

## Normative MVP implementation plan

The MVP implementation MUST follow this plan unless the user explicitly
changes the project scope or ordering.

### 0. Build the `f2e2do` unattended testbed

Before implementing the CTAP2.1 core, the project SHOULD provide an
unattended `cmd/f2e2do` program that uses the proposed Go passkey package as a
relying-party harness and a minimal platform client.

It MUST drive registration and login over the host-side HID device, including
client-data construction, PIN authorization, CTAP2 requests, and WebAuthn
response verification. It SHOULD be used to steer CTAP2.1 implementation and
debug interoperability bugs. It does not replace the later real-browser
validation of the Tamago target.

### 1. Freeze the protocol profile

- Target the leanest CTAP2.1-only behavior supported by the selected
  end-to-end client.
- Select and document one PIN/UV auth protocol. The authenticator MUST NOT
  advertise `FIDO_2_0` or implement CTAP2.0 compatibility paths solely for
  general compatibility.
- Keep the browser-facing transport limited to USB HID and CTAPHID commands
  needed for CTAP2: `INIT`, `CBOR`, `KEEPALIVE`, `CANCEL`, and correct error
  handling. CTAP1/U2F remains out of scope.
- Implement `authenticatorGetInfo` before relying on any other CTAP2 command.
  It MUST advertise only implemented and tested versions, options, transports,
  algorithms, and PIN/UV capabilities.

### 2. Establish the Safe boundary

The authenticator MUST depend on interfaces for:

- PIN state, retry counters, and PIN/UV token state;
- credential creation and lookup;
- private-key signing without exposing private keys;
- atomic signature-counter increments; and
- complete authenticator reset.

The MVP MAY use `safe.Memory`, but protocol code MUST NOT depend on its
in-memory implementation details. The Safe MUST remain replaceable by another
backend later.

### 3. Implement PIN/UV negotiation

`authenticatorClientPIN` (`0x06`) MUST implement the subcommands required by
the selected CTAP2.1 PIN/UV protocol for this flow:

- `getPINRetries`;
- `getKeyAgreement`;
- `setPIN`; and
- PIN-token acquisition with `mc` and `ga` permissions.

The implementation MUST enforce encrypted PIN handling, shared-secret
establishment, retry behavior, token expiry, permission checks, RP binding,
and invalid-authentication errors. Legacy `getPinToken` MUST NOT be added
unless a concrete end-to-end target requires CTAP2.0 compatibility.

### 4. Implement passkey registration

`authenticatorMakeCredential` (`0x01`) MUST:

- validate the request and supported algorithm;
- validate PIN authorization when supplied;
- accept user presence implicitly under the MVP exception;
- generate an ES256 credential key pair;
- create and persist a discoverable credential for `rk=true`;
- build correct authenticator data, including RP ID hash, flags, counter,
  AAGUID, credential ID, and COSE public key; and
- return a `none` attestation response.

### 5. Implement passkey authentication

`authenticatorGetAssertion` (`0x02`) MUST:

- validate the request and RP binding;
- resolve a discoverable credential by RP ID when `allowList` is absent;
- support credential-ID lookup when an allow list is supplied;
- validate PIN authorization when supplied;
- accept user presence implicitly under the MVP exception;
- set UP/UV flags consistently;
- increment the signature counter atomically; and
- sign `authenticatorData || clientDataHash` with the selected credential.

When `allowList` is omitted, the authenticator MUST enumerate discoverable
credentials for the RP in reverse creation order. If more than one credential
matches, this displayless authenticator MUST return `numberOfCredentials` and
retain the request state needed by `authenticatorGetNextAssertion` (`0x08`).
Each next-assertion response MUST use the next credential and omit
`numberOfCredentials`; the sequence MUST expire after 30 seconds of inactivity.
When an allow list is present, the authenticator MUST select one matching
credential and MUST NOT return `numberOfCredentials`.

Credential storage MUST allow distinct user IDs for the same RP while
capacity remains. Creating a credential for the same RP and user ID MUST
replace that account's existing credential. Storage exhaustion MUST return
`CTAP2_ERR_KEY_STORE_FULL`.

### 6. Implement reset and state clearing

`authenticatorReset` (`0x07`) MUST clear all credentials, PIN state, retry
counters, PIN/UV tokens, signature counters, and other resettable
authenticator state. Under the MVP user-presence exception, reset MAY be
accepted immediately.

### 7. Verify the vertical slice

The implementation MUST include unit and protocol-vector tests for PIN
negotiation, CBOR validation, credential storage, signatures, flags, counters,
authorization failures, and reset behavior.

The MVP is complete only when a real browser and relying party can register a
discoverable passkey and authenticate with it through the Linux `dummy_hcd`
USB HID path. Tests MUST observe the actual CTAPHID packets and CTAP2 response
status bytes, not only direct calls to `authenticator.Process`.

Credential management, `hmac-secret`, and other nonessential CTAP2 features
are post-MVP and MUST NOT be advertised until separately implemented and
tested.

## Implementation style and presentation goals

- Follow the existing repository's idiomatic Go style. Keep code readable,
  direct, and Go-shaped; avoid Java-style ceremony, unnecessary classes,
  getters/setters, deep abstraction layers, or interfaces without a clear
  boundary.
- Refrain from adding superfluous comments. Comments MUST explain something a
  human reader would otherwise have to infer, such as a protocol invariant,
  security decision, portability constraint, or non-obvious implementation
  choice. Do not narrate obvious code.
- Treat documentation as part of the human-facing design. Every exported Go
  symbol MUST have a concise GoDoc comment, and unexported symbols SHOULD be
  documented when doing so improves comprehension of the protocol or state
  model. When modifying an existing package, add missing GoDoc to exported
  symbols within the scope of that change.
- Use concrete, repository-native language. Avoid canned assistant prose,
  generic explanations, repetitive summaries, and other writing that sounds
  machine-generated or detached from the code.
- Do not implement COSE or other established cryptographic/data formats from
  scratch. Reuse suitable Go libraries, including the existing COSE
  dependency where appropriate, and verify that dependencies are compatible
  with the Tamago target before relying on them.
- Never choose a new library or dependency autonomously. When a library would
  help, present the viable options, tradeoffs, and Tamago compatibility notes,
  then ask the user for their take before selecting or adding it.
- Prefer reusing the Go ecosystem and standard library when that demonstrates
  useful portability between ordinary Go and Tamago. Do not replace a sound,
  portable library implementation with handwritten protocol code merely for
  novelty.
- Preserve and extend the repository's explicit low-level byte-handling style
  where it improves clarity and control. The `io.Reader`-based CTAPHID parsers,
  fixed-size packet structures, length checks, and sequencing invariants are
  intentional strengths: byte wrangling is welcome when it is bounded,
  testable, and safe.
- The conference demonstration should show both sides of embedded Go: broad
  ecosystem compatibility with Tamago and precise low-level protocol work in
  ordinary, portable Go.

## Commit style

Commit subjects must use this format:

```text
package name: commit message
```

For code in a nested package, include both the package name and the package
that contains it in the scope, for example:

```text
parent/child: commit message
```

Use a longer commit message body when the change needs additional explanation.
Keep the subject concise and focused on the change.

## Architecture

The intended data path is:

```text
USB HID device
    -> transport/device adapter
    -> CTAPHID framing and arbitration
    -> CTAP2 command dispatch
    -> authenticator state, credential store, crypto, and user verification
    -> CTAP2 response
    -> CTAPHID response packets
```

Current repository layout:

- `cmd/f2do_linux/main.go`: Linux `dummy_hcd` reader/writer, logging,
  profiling, and signal handling. Keep Linux-specific setup here.
- `setup_dummy_hcd.sh`: creates a `f2do` USB HID gadget through Linux
  configfs, `libcomposite`, and `dummy_hcd`.
- `fido2_descriptor`: binary FIDO HID report descriptor used by the gadget.
- `ctaphid/`: channel IDs, initialization/continuation packet parsing,
  transaction assembly, response fragmentation, and CTAPHID command handling.
- `authenticator/`: CTAP2 command byte dispatch and CBOR request/response
  structures.
- `safe/`: storage/PIN abstraction and an explicitly non-production in-memory
  implementation.
- `apdu/`: incomplete APDU parsing groundwork for CTAP1/U2F or other
  ISO7816-style transport work.
- `lib/set`, `lib/tmap`: small generic helpers.
- `lib/weblog`: optional server-sent-event logger and browser viewer.

The protocol packages should remain as portable as possible. Avoid pulling
Linux syscalls, filesystem assumptions, HTTP servers, or host-only utilities
into code that must eventually compile for Tamago.

## CTAPHID invariants

For the current 64-byte HID report configuration:

- An initialization packet is 4-byte CID, 1-byte command with bit 7 set,
  2-byte big-endian payload length, then 57 payload bytes.
- A continuation packet is 4-byte CID, 1-byte sequence number, then 59 data
  bytes.
- Continuation packets must use strict ascending sequence numbers and the
  same CID as the initialization packet.
- `0xffffffff` is the broadcast CID used by `CTAPHID_INIT` to allocate a
  channel. CID 0 is reserved.
- The mandatory CTAPHID commands are `MSG`, `CBOR`, `INIT`, `PING`, `CANCEL`,
  `ERROR`, and `KEEPALIVE`. Optional commands must not be advertised or
  treated as implemented unless their specified behavior exists.
- CTAPHID transactions need correct atomicity, timeout, abort/resynchronizing,
  and concurrency behavior. A stalled partial transaction must not permanently
  block the device.
- The CTAPHID layer and CTAP message layer have distinct status/error
  namespaces. Preserve that distinction when translating handler failures.

When changing framing code, test single-packet, multi-packet, invalid-length,
invalid-sequence, wrong-CID, aborted, timeout, and concurrent-channel cases.
Never weaken validation merely to make a client test pass.

## CTAP2 invariants

- CTAP2 commands are a command byte followed by CTAP2 canonical CBOR.
- CBOR request and response map keys, integer widths, byte strings, required
  fields, and optional-field behavior must follow the specification exactly.
- A CTAP2 response begins with a CTAP status code; successful responses then
  contain the command-specific CBOR payload.
- MVP exception: user presence is implicit. Whenever a real authenticator
  would wait for user presence or another user gesture, the MVP may accept
  immediately without waiting for a physical button, touch, or other input.
  Do not add a user-presence device interface solely for the MVP. This is a
  deliberate demo shortcut, not production behavior or CTAP conformance; keep
  the exception isolated so it can be replaced by an explicit user-presence
  interface later.
- `authenticatorGetInfo` is capability negotiation. Every advertised version,
  option, extension, transport, and management feature creates compatibility
  obligations. Do not advertise functionality that is not implemented and
  tested.
- `authenticatorMakeCredential` must validate the request, enforce user
  presence/user verification policy, select a supported algorithm, generate a
  credential key pair, construct authenticator data and attestation, and
  persist the credential when required. Discoverable credentials require
  durable lookup state.
- `authenticatorGetAssertion` requires correct credential lookup, RP binding,
  signature generation, sign-counter handling, and
  user-presence/user-verification flags.
- `authenticatorGetNextAssertion` is a stateful continuation of
  `authenticatorGetAssertion`. Preserve request bindings, credential ordering,
  and the 30-second continuation window, and clear this state on unrelated
  commands.
- Client PIN and PIN/UV authorization are security protocols, not just a PIN
  comparison. Implement the negotiated protocol, shared-secret/key agreement,
  encryption, authentication, permissions, retries, token lifetime, and
  reset behavior from the specification.
- `hmac-secret` must not be listed in `getInfo` until credential-bound random
  material, key agreement, encryption/decryption, and extension response
  processing are implemented correctly.
- Reset is destructive: it must clear credentials, PIN/UV state, counters,
  extension state, and other persistent authenticator state required by the
  specification.
- Error paths must return the specified CTAP status code and must not leak
  private keys, PIN material, or unnecessary credential metadata.

The current code is a scaffold. In particular, `makeCredential` currently
rejects requests, `reset` is a no-op, `getInfo` advertises features that are
not all implemented, and `safe.Memory` is not a durable credential store.
Do not describe the project as a conforming FIDO2 authenticator until those
gaps are resolved and interoperability tests pass.

## Tamago adaptation (secondary priority)

CTAP2.1 protocol correctness and browser interoperability take precedence over
Tamago-specific work. The Tamago adaptation is a separate implementation track
and MUST preserve the same portable CTAP2.1 core, interfaces, and behavior.

The conference demonstration should make this separation visible: a
well-designed Go protocol codebase can be adapted to Tamago by implementing
platform interfaces and calling substantially the same functions.

The USB Armory Mk II/Tamago target is the production constraint. For new code:

- Keep cryptographic and protocol logic independent of Linux and standard
  host I/O where practical.
- Isolate USB controller, HID endpoint, timers, entropy, persistent storage,
  user-presence input, and console/logging behind small interfaces.
- Do not assume `os.OpenFile`, `/dev/hidg*`, configfs, `net/http`, `pprof`, or
  Unix signals exist on Tamago.
- Use an entropy source suitable for the target. Never use deterministic test
  randomness in production credential or channel generation.
- Treat persistent credential storage and key protection as security-critical;
  an in-memory implementation is useful for tests but is not a final design.
- Check Tamago/compiler support before introducing a dependency on reflection,
  cgo, unsupported syscalls, filesystem APIs, or platform-specific assembly.

Keep the CTAPHID and authenticator cores reusable between the Linux harness and
the Armory target. Device bootstrap code may differ; protocol behavior must
not.

## Local development and testing

The system must have Nix installed. If Nix is not installed, tell the user
that it is required and refuse to continue working until it is installed.
Always activate the repository's Nix development environment before doing any
work.

Normal Go commands use the module's declared Go version in `go.mod`:

```sh
go test ./apdu ./ctaphid ./lib/set ./lib/tmap
go test ./safe
go build ./cmd/f2do_linux
```

`lib/weblog/TestWeblog` is a long-running demonstration that emits 10,000
events with a delay. Do not include it in routine test runs. Run it only when
explicitly testing the web logger.

When a dependency or target tool is unavailable, report that limitation; do
not alter protocol code or check in generated/vendor replacements merely to
make an offline environment pass.

### `dummy_hcd` integration path

When local end-to-end testing is required, use the existing Linux gadget
harness rather than bypassing CTAPHID:

```sh
sudo ./setup_dummy_hcd.sh up ./fido2_descriptor
go run ./cmd/f2do_linux --dummyhcd-device-path /dev/hidg0
```

Use a FIDO/WebAuthn client or protocol test tool against the host-side HID
device exposed by the gadget. Verify the actual report bytes and CTAPHID
responses, not only direct calls to `authenticator.Process`.

Tear down the gadget after testing:

```sh
sudo ./setup_dummy_hcd.sh down
```

These commands require a Linux kernel with configfs, `libcomposite`, and
`dummy_hcd`. They require elevated privileges and can affect the host's USB
gadget state; inspect status before teardown and do not remove unrelated
configfs gadgets.

## Change discipline

- Read the relevant normative section of the FIDO document before changing a
  wire format or authenticator command.
- Prefer small, testable changes. Add protocol-vector tests for every new
  command and negative tests for malformed input.
- Keep generated `*_string.go` files synchronized with their source constants;
  do not hand-edit generated output unless the repository's generation flow is
  unavailable and the change is mechanically equivalent.
- Preserve unrelated working-tree changes.
- Do not add real secrets, private keys, credential databases, or generated
  device artifacts to the repository.
- Before claiming completion, run the narrowest relevant unit tests, then a
  `dummy_hcd` integration test when the change affects USB, CTAPHID, CBOR
  dispatch, or authenticator responses.
