# GoLab 2026 talk brief: "The missing OS is an adapter" (revised)
September 16, 2026 - bullet points rewritten following Toastmasters presentation advice

## What changed in this revision

The slide bullets are rewritten to follow the Toastmasters resource library's presentation guidance:

- **One point per slide.** Each slide now has a single on-screen point; supporting detail moved into "Say" lines that live in speaker notes, not on screen.
- **Short text, capped lists.** Slide text is short sentences and bullet points; lists stay at five or six items maximum.
- **Slides are not the script.** Nothing on a slide is meant to be read verbatim. The audience listens; the slide reinforces.
- **Slides are not the handout.** Detail, sources, and caveats live in speaker notes and the source ledger. The repo link is the handout.
- **Build complex visuals step by step.** Byte layouts and architecture diagrams reveal one element at a time instead of landing as a wall of detail.

Advice sources:
- https://toastmasters.org/resources/public-speaking-tips/visual-aids-and-props
- https://www.toastmasters.org/magazine/magazine-issues/2023/feb/effective-slide-presentations
- https://www.toastmasters.org/magazine/magazine-issues/2019/sep/make-your-slides-sing
- https://www.toastmasters.org/magazine/magazine-issues/2023/apr/back-to-the-basics-visual-aids

**Format convention used below:** for each slide, **On the slide** is exactly what the audience sees. **Say** is spoken content for speaker notes. Nothing technical was cut; it moved.

## One-paragraph answer

The strongest version of this talk is not "Go can run on bare metal." TamaGo already proves that, and the audience can learn it from a README. The stronger claim is: **if the important part of an embedded system is ordinary Go, bare metal becomes a deployment target rather than a second codebase.** Use f2do as the evidence. Start with a working FIDO2 authenticator on Linux, expose the small Linux shell around it, then peel that shell away until only transport, persistence, entropy, time, and user presence remain as hardware seams. The reveal is that the hard protocol and security logic, its tests, and its ecosystem dependencies do not know whether Linux exists. The live USB Armory/TamaGo implementation supplies concrete hardware evidence: the same ordinary-Go core moves from the Linux development shell onto bare metal and works as a real authenticator.

## Recommended thesis

> The most useful abstraction in bare-metal Go is not a hardware abstraction layer. It is a well-factored ordinary Go program.

Supporting line:

> Do not port the application to firmware. Keep the application, and replace the outside world.

This framing is opinionated and demonstrated twice: Linux makes the architecture easy to inspect and test, while the completed USB Armory/TamaGo implementation proves that f2do can replace the outside world without replacing its core.

## Narrative scheme for a 40-minute slot

Target 30-32 minutes of prepared technical material and protect 8-10 minutes for questions. If the event enforces a hard five-minute Q&A, use the spare time for the demo rather than adding slides. About 15 slides, with code used as evidence rather than decoration and the completed hardware implementation shown live. This is a language-conference talk: dense diagrams, real byte layouts, short source excerpts, and candid caveats. No business-deck cards, fake KPIs, or slogan-per-slide pacing.

### Act I - Break the audience's model (5 minutes)

**1. Cold open: remove the OS**

On the slide:
- One full-screen diagram: browser -> USB -> security key. Nothing else.

Say:
- Remove the Linux box from the device. Ask: what part of a FIDO2 key actually needs an operating system?
- Do not introduce TamaGo in the first minute.

**2. The usual firmware tax**

On the slide:
- Two columns: host prototype / firmware rewrite.

Say:
- The split world duplicates parsers, crypto glue, tests, logging, and dependency choices.
- The second codebase is treated as inevitable. It is an architecture choice.

**3. The proposition**

On the slide:
- One sentence: "Keep ordinary Go in the middle; make the environment an adapter."

Say:
- Two thin shells feed the same core: Linux/dummy_hcd for host development, and USB Armory/TamaGo for the on-stage authenticator.
- Tell the audience they will see the hardware implementation live, then show why the same core can inhabit both environments.

### Act II - Prove that f2do is ordinary Go (12 minutes)

**4. Enough FIDO to understand the machine**

On the slide:
- One diagram: WebAuthn request -> CTAP2 CBOR command -> CTAPHID framing -> 64-byte USB HID reports.

Say:
- Keep this to two minutes. FIDO2 is the workload here, not the subject.
- A site asks the browser/OS for a credential operation; the platform talks CTAP to an external authenticator; the authenticator creates or uses a per-site credential and returns signed data. The private key stays on the authenticator.
- Define relying party, authenticator, registration, assertion, and user presence, then stop.
- This is a good workload because it mixes hostile byte parsing, state, cryptography, persistence, concurrency, and physical transport. It is not a blinking-LED example.

**5. USB is where the claim gets real**

On the slide:
- One real 64-byte CTAPHID report, built field by field: 4-byte channel ID, command/sequence byte, 2-byte length, payload.

Say:
- Reveal the fields one at a time as you name them. Do not show the finished layout first.
- An initialization report carries 57 payload bytes; continuation reports carry 59, with a 7-bit sequence number. A larger CBOR command becomes a stateful transaction across reports.
- Point at f2do's `Transaction`, `NewTransaction`, `Continue`, and `formatResponse` paths: lengths, endian encoding, partial messages, sequence errors, bounded buffers.
- The claim is not "USB is easy in Go." USB is still USB. The claim is that the difficult protocol state machine can be ordinary, host-tested Go.

**6. The repository reveal**

On the slide:
- One package map: `cmd/f2do_linux` (environment adapter), `ctaphid` (framing/arbitration), `authenticator` (protocol behavior), `safe` (storage/crypto boundary). Draw the Linux-specific area tiny.

Say:
- The shell is small. The core is ordinary packages.

**7. Seam 1: bytes in, bytes out**

On the slide:
- `type Handler func(data []byte) (resp []byte, err error)`
- `NewArbitrator(authn.Process)`

Say:
- The protocol code accepts a function, not an OS or a USB stack.
- Two small seams matter more than one large device abstraction.

**8. Seam 2: secrets have a boundary**

On the slide:
- `safe.Safe` = `PINStore` + `CredentialStore` + `Resetter`.

Say:
- Linux uses `safe.NewMemory()` today. That is for tests and local development, not firmware persistence.
- Hardware can supply persistent storage, hardware-backed keys, or secure-element behavior without rewriting CTAP2.
- The security angle: the private key never leaves the Safe implementation.

**9. Ecosystem code, not a sealed embedded dialect**

On the slide:
- Third-party CBOR, COSE, logging, and passkey packages, plus the standard library.

Say:
- Concretely: `fxamacker/cbor`, `go-cose`, `zap`, `passkey`, plus standard `crypto/*`, `encoding/binary`, `io`, `sync`, `time`.
- The point is not that every Go package works. The point is that compatibility is the default question, not "rewrite it in C."

**10. Tests run where development is cheap**

On the slide:
- `go test`: transaction sequencing, malformed packets, error framing, APDU parsing.

Say:
- Most debugging happens with `go test`, normal tooling, and deterministic host inputs before hardware enters the loop.
- This is the slide that makes the talk useful even to people who never use TamaGo.

### Act III - TamaGo changes the outside world (8 minutes)

**11. Only now introduce TamaGo**

On the slide:
- "TamaGo: Go applications on bare metal. Runtime and drivers supply the outside world."

Say:
- A Go distribution/runtime target that runs Go applications without an underlying OS on supported processors.
- Same language, runtime, and toolchain model crossing the OS boundary. Not a transpilation fairy tale.

**12. What survives, what must be supplied**

On the slide (two columns, five lines each):

Survives:
- language, GC, goroutines
- broad standard library
- pure-Go dependencies
- package structure and tests

Must be supplied:
- USB/device drivers
- persistent storage, secure keys
- entropy (`crypto/rand` from SoC support)
- clocks, interrupts, user presence
- OS-shaped APIs, syscalls

Say:
- State the caveats plainly: no cgo; no users, signals, or environment; no async goroutine preemption; single-core blocking needs care.
- Candor makes the portability claim credible.

**13. The actual porting diff**

On the slide:
- Side-by-side entry points, about five lines each. Linux: open dummy_hcd, read report, `h.Process`, write reports. USB Armory: configure USB HID endpoint, receive report, `h.Process`, transmit reports.

Say:
- Both sides construct the same authenticator and arbitrator; only Safe and user-presence implementations swap.
- Use the real USB Armory/TamaGo entry point. The small diff is evidence that the seam held in the completed implementation.

### Act IV - Live hardware evidence and judgment (5 minutes)

**14. The lineage: fidati proved the path; f2do refines it**

On the slide:
- `fidati` -> `f2do`: proven USB Armory/TamaGo path, refined protocol core, live FIDO2 authenticator.

Say:
- `gsora/fidati` is the earlier project that proved the USB Armory Mk II and TamaGo hardware path.
- f2do is its refinement and update, not an unrelated rewrite betting on untested hardware.
- The live f2do demo demonstrates the updated CTAP2 architecture on that path; do not present fidati as the finished destination.

**15. Closing: the missing OS is an adapter**

On the slide:
- The opening diagram again, with Linux replaced by a small box labeled "outside world."
- Three lines:
  1. Put protocol logic in ordinary packages.
  2. Test it on the host with normal Go tools.
  3. Port the environment, not the application.

Say:
- End with the thesis, not a list of TamaGo features.

## A fair C comparison

Use C as a control group, not a punching bag. Compare the same level of abstraction. Do not put f2do application code beside a low-level USB-controller driver and claim Go removed the complexity. A fair comparison is:

- TinyUSB's device-side HID example for the C path, because it is a mature cross-platform USB stack rather than hand-written register code.
- TamaGo's USB device package plus the f2do adapter for the Go path.
- On both sides, separate stack-owned USB mechanics from application-owned report handling.

One strong two-slide sequence:

**C slide: what a normal embedded HID stack asks the application to own**

On the slide - short excerpts from TinyUSB's official example, nothing else:

```c
while (1) {
    tud_task();
    hid_task();
}

void tud_hid_set_report_cb(
    uint8_t instance, uint8_t report_id,
    hid_report_type_t report_type,
    uint8_t const *buffer, uint16_t bufsize) {
    // application handles bytes from the OUT endpoint
}
```

Say:
- Walk the callback signature, then show the descriptor callback and endpoint declaration on the next build step:

```c
uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
    return desc_hid_report;
}

TUD_HID_DESCRIPTOR(..., EPNUM_HID,
    CFG_TUD_HID_EP_BUFSIZE, 5)
```

- What this fairly demonstrates: device firmware owns callbacks, buffer pointers and lengths, descriptor lifetime, endpoint configuration, readiness/completion, and bus lifecycle. TinyUSB handles a great deal underneath. C is not the problem; this is the natural device-side USB surface.

Sources:
- https://github.com/hathach/tinyusb/blob/master/examples/device/hid_composite/src/main.c
- https://github.com/hathach/tinyusb/blob/master/examples/device/hid_composite/src/usb_descriptors.c
- For raw HID in/out rather than keyboard/gamepad semantics: https://github.com/hathach/tinyusb/blob/master/examples/device/hid_generic_inout/src/main.c

**Go slide: where f2do puts the complexity**

On the slide:

```go
packet, err := io.ReadAll(io.LimitReader(device, 64))
resp, err := h.Process(packet)
for _, report := range resp {
    _, err = device.Write(report)
}
```

Say:
- Zoom into `Transaction.Continue`, not to claim it is shorter, but to show that the state machine uses slices, `io.Reader`, errors, tests, and ordinary package boundaries.
- The punchline is not line count. It is that the USB-facing adapter and the FIDO transport state machine are separate, so the latter is reusable and testable on Linux.
- Put the real TamaGo callback beside the Linux read/write loop. The comparison should show the completed adapter and the shared transport state machine, not an intended architecture.

## Demo scheme

### Live hardware demonstration: one request, same core

Use a controlled A/B sequence when showing the implementation:

1. On Linux, run f2do against dummy_hcd.
2. Use a real WebAuthn/FIDO2 client interaction or a deterministic CTAPHID test vector to request GetInfo or create/use a credential.
3. Keep logs visible only long enough to show the path: USB report -> arbitrator -> authenticator -> Safe.
4. Run the same core test suite or a focused test immediately after.
5. Repeat the operation on USB Armory and show the host sees the live board as an authenticator.

The hardware should perform a real authenticator operation using the same core. The demonstration should establish identity of that core, not merely that LEDs blink or that a board boots.

### Demo safety

Treat the USB Armory/TamaGo implementation as complete before the talk, then protect the live demonstration against ordinary stage failures with three presentation levels:

- A: live Linux + live hardware, the planned demonstration.
- B: live Linux + a short prerecorded interaction from the same completed hardware build if the stage setup fails.
- C: live Linux + the completed hardware adapter diff, build artifact, and captured host exchange if the board or venue USB path fails.

GetInfo is safer than a complete registration ceremony. A full passkey flow is more legible to the audience but has more browser, origin, USB, and timing failure modes. If using it, perform it once as the emotional payoff, not as the sole technical evidence.

## Slide and visual language

- One point per slide. If a slide needs several points, build them in one at a time.
- Maximum five or six short lines of text per slide. Everything else goes to speaker notes.
- Slides are not the handout. The repo link and the source ledger are the handout; do not cram reference material on screen.
- Code excerpts stay at 5-10 lines. Highlight signatures and composition lines, not function bodies. Never read code verbatim; talk through what it proves.
- Reuse one architecture diagram throughout. Each act removes or swaps one layer so the audience builds a mental model rather than decoding new diagrams.
- Build complex visuals step by step: reveal the byte-layout fields and diagram layers in sequence instead of showing finished walls of detail.
- Use a plain, high-contrast technical style. A dark terminal/code theme is fine if it matches how the talk feels; the key is readable code and diagrams, not a polished company template.
- Favor repeated technical diagrams over decorative metaphors: packet layout, call graph, package boundary, then platform swap.
- Show the USB Armory photo only from an official/project source or your own photo.
- Put source links in speaker notes or a final appendix, not on every main slide.
- Stand beside diagrams and face the audience; the slides support you, they do not replace you.

## Claims to make carefully

- Say "broad/full language and standard-library support under GOOS=tamago, with caveats for OS assumptions," not "all Go code runs unchanged."
- Say "pure Go end to end for this firmware path" and point to the live USB Armory/TamaGo demonstration as the evidence.
- Do not imply the upstream `GOOS=none` proposal has been accepted. Use it as evidence that the boundary is being discussed upstream.
- Avoid equating absence of C with automatic safety or security. The real security story is smaller trusted composition, reviewable Go, explicit key boundaries, and host-testable protocol logic.
- Do not present `safe.NewMemory()` as firmware persistence. It is explicitly for tests and local development.

## Demo preparation between now and the talk

1. Freeze the completed USB Armory command target: board setup, USB report receive/transmit, common `authenticator.New` and `ctaphid.NewArbitrator` calls.
2. Choose one short, legible authenticator operation for the stage and rehearse it end to end with the actual browser, host, cable, and board.
3. Keep the transport-agnostic integration harness that feeds 64-byte reports and records responses available as supporting evidence on Linux and hardware.
4. Capture the final hardware interaction, host exchange, adapter diff, and build artifact after the demo freeze. These are stage-failure fallbacks, not substitutes for unfinished implementation.
5. Use `fidati` to explain project lineage and the already-proven board/USB path; use f2do to show the refined architecture.
6. Freeze the demo two weeks before GoLab, then rehearse the live-to-fallback transition so a venue failure costs seconds rather than the talk.

## Optional stronger title/abstract direction

The scheduled title is clear but generic. If title changes are still possible, a sharper version would be:

**"The Missing OS Is an Adapter: Taking Ordinary Go to Bare Metal"**

Subtitle or abstract hook:

"I built a FIDO2 security key as a normal Go program first: standard crypto, third-party CBOR and COSE packages, host tests, pprof, and a Linux USB gadget. Then I removed Linux. This is a practical account of the seams that made the same protocol and security core useful on bare metal with TamaGo, what really carried over, and what the hardware still forced me to own."

If the published title must stay, use "The missing OS is an adapter" as the first and last line of the presentation.

## What would change this scheme

- If the completed hardware diff contains broader changes inside `ctaphid` or `authenticator` than the talk's thesis suggests, show those changes plainly and explain what the portability boundary actually became.
- If the completed Safe implementation is the most interesting hardware work, lean into "security boundaries across host and hardware" as the second half.
- If the slot is confirmed shorter than 40 minutes, preserve the USB byte-layout, repository seam, limitations, and demo slides. Cut ecosystem examples first.

## Sources

- Private project: https://github.com/geesawra/f2do
- TamaGo: https://github.com/usbarmory/tamago/
- Compatibility: https://github.com/usbarmory/tamago/wiki/Compatibility
- Internals: https://github.com/usbarmory/tamago/wiki/Internals
- Example application: https://github.com/usbarmory/tamago-example/
- Go bare-metal proposal: https://go.dev/issue/73608
- Older PoC: https://github.com/gsora/fidati
- Adjacent production-scale project: https://github.com/usbarmory/GoKey/
- GoLab schedule: https://golab.io/schedule
- TinyUSB HID composite example: https://github.com/hathach/tinyusb/blob/master/examples/device/hid_composite/src/main.c
- TinyUSB HID composite descriptors: https://github.com/hathach/tinyusb/blob/master/examples/device/hid_composite/src/usb_descriptors.c
- TinyUSB generic HID in/out: https://github.com/hathach/tinyusb/blob/master/examples/device/hid_generic_inout/src/main.c
- FIDO Alliance CTAP 2.2 review draft: https://fidoalliance.org/specs/fido-v2.2-rd-20241003/fido-client-to-authenticator-protocol-v2.2-rd-20241003.html
- Toastmasters advice used for this revision: the four links listed at the top.
