# vomit-enforcer

A pathetic attempt at an STM32-based FIDO2 security key built to resist a
lab: its one secret lives only in battery-backed RAM, under always-powered
anti-tamper, and losing power means the secret is gone.

`systemd-cryptenroll`, OpenSSH and browsers use it as they would a YubiKey:
one PIN, and a separate key for every site or disk, all derived from the one
secret.

> /!\ AI SLOP AHEAD. Work in progress, built up piece by piece. Read the code
> before trusting it with anything; [AUDITING.md](AUDITING.md) says where to
> start.

## Status

| Part | State |
| --- | --- |
| Vault and key derivation (`vomit-core`) | Tested on a PC; known-answer vectors checked against an independent Python implementation. |
| FIDO2 logic (`vomit-link`, `vomit-ctap`) | Tested on a PC, including against python-fido2 and libfido2. |
| Firmware (`fw-core`, `fw-bridge`) | **Works on the boards** (F411 Black Pill + RP2040-Zero): `systemd-cryptenroll` enrol and `systemd-cryptsetup` unlock of a LUKS2 volume, a wrong PIN refused, and a power cut wiping the core. Registering and signing in on WebAuthn test sites works in a browser. |
| Debug port | Open. Anyone with an ST-Link can read the vault and the master key, then guess the PIN offline. Fine for development, not for real use. |
| Tamper input, readout protection, enclosure | Not started. |
| PIN on the device itself (dial) | Not started. For now the host asks for the PIN, as with any FIDO2 key. |

One thing to know before you enrol a real disk: **this device forgets
everything when it loses power.** That is the point of it. A LUKS volume
enrolled with it must keep another way in (a passphrase or recovery key).

## How it fits together

```
 HOST                    RP2040 "bridge"                    STM32F411 "core"
 (systemd, ssh,          not trusted, holds no secrets      trusted, holds the vault
  browser)
     │                  ┌───────────────────────┐         ┌──────────────────────────┐
     │   USB FIDO HID   │ USB device            │  UART   │ frame parser             │
     ├─────────────────►│ CTAPHID: channels,    ├────────►│ CTAP2 commands           │
     │◄─────────────────┤ reassembly, keepalive │◄────────┤ credentials (P-256)      │
     │                  │ framing               │ 3 wires │ vault                    │
                        └───────────────────────┘         │ button = "touch"         │
                                                          └──────────────────────────┘
                                          ▲
                        later: isolator and tamper shell go here
```

The bridge is the only part a host can reach. It reassembles a request and
passes it to the core as one checksummed frame. The core treats every byte from
the bridge as hostile. The secret a host finally receives is encrypted between
the host and the core, so the bridge only carries ciphertext for it.

| Directory | What | Runs on |
| --- | --- | --- |
| [`vomit-core`](vomit-core) | The vault: PIN-locked seeds, failure counter, wipe, key rotation. | anywhere (`no_std`) |
| [`vomit-link`](vomit-link) | CTAPHID, the UART frame format, and the bridge as one state machine. | anywhere (`no_std`) |
| [`vomit-ctap`](vomit-ctap) | The CTAP2 authenticator and the core's main loop, minus hardware. | anywhere (`no_std`) |
| [`sim`](sim) | Bridge and core wired together on a PC, USB side on a Unix socket. | PC |
| [`tests`](tests) | End-to-end tests driving the simulator with real FIDO clients. | PC |
| [`fw-core`](fw-core) | Core firmware: UART, button, LED, backup registers. | STM32F411 Black Pill |
| [`fw-bridge`](fw-bridge) | Bridge firmware: USB HID, UART, status light. | RP2040-Zero |
| [`bench`](bench) | Measures Argon2id on the F411. | STM32F411 Black Pill |
| [`tools/kat.py`](tools/kat.py) | Independent Python implementation of the vault's derivations. | PC |

The two firmwares are thin: they move bytes between the hardware and state
machines that live in the `no_std` crates. That is why nearly everything can be
tested without a board.

## What kind of FIDO2 key it is

* CTAP 2.0, PIN protocol 1, ES256 credentials, the `hmac-secret` extension
  (which is what `systemd-cryptenroll` builds a disk key from). No U2F.
* **One PIN.** Nothing works without it. A credential's key is derived from
  the seed that the PIN unlocks, and that seed is only held in RAM for 60
  seconds after a correct PIN. The device says so up front (`alwaysUv`).
* **Nothing is stored per credential.** A credential ID is a flags byte, a
  random nonce and two tags; the private key is re-derived from the seed, the site and the nonce
  ([`cred.rs`](vomit-ctap/src/cred.rs)). So there are no "resident" keys, and
  wiping the seed kills every credential at once.
* **While locked it answers one question:** "is this credential ID yours?",
  yes or no, with no signature. `systemd-cryptsetup` asks this before it asks
  for the PIN and gives up without an answer. The answer comes from a device
  key that is unrelated to the seed. Anyone with the cable can ask.
* **The disk secret (`hmac-secret`) always needs a touch,** even with the PIN.
* Wrong PINs go through the vault: counted before they are checked, a growing
  lockout after each, and a full wipe after eight in a row.
* A touch means the KEY button on the core board. A button already held down
  does not count.
* **Room for per-credential policy.** The flags byte in a credential ID is
  covered by its tags and mixed into its keys. Only 0 ("PIN and touch") exists
  now; IDs with other values are refused. Host attestation (below) would be a
  flag.

## Try it on a PC

Everything except the two `main.rs` files runs here.

```sh
nix-shell                                   # or install Rust, python-fido2 and libfido2 yourself
cargo test                                  # unit tests for the three library crates
cargo build -p vomit-sim
python3 -m unittest discover -s tests -v    # 47 end-to-end tests
python3 tools/kat.py --check
```

The end-to-end tests start the simulator and talk to it with:

* **python-fido2** (Yubico's client library), through its own CTAPHID code;
* **libfido2** (the C library behind `systemd-cryptenroll`, `systemd-cryptsetup`
  and OpenSSH), making the same calls in the same order as those programs:
  enrol with a PIN, the silent "is this credential yours?" probe at unlock,
  then the real unlock; and `ssh-keygen -t ecdsa-sk` followed by a signature.

To poke at it by hand: `cargo run -p vomit-sim -- --verbose` and connect to
`/tmp/vomit-sim.sock` (see [`tests/sim.py`](tests/sim.py)).

## Try it on hardware

You need an STM32F411 Black Pill with an ST-Link, and an RP2040-Zero.

### Wiring

| Black Pill (core) | RP2040-Zero (bridge) |
| --- | --- |
| PA9 (TX) | GP1 (RX) |
| PA10 (RX) | GP0 (TX) |
| GND | GND |
| 5V | 5V |

Only the Zero plugs into the PC; it powers the Black Pill through the 5V wire.
Keep the ST-Link on the Black Pill for flashing and logs, but connect only its
SWDIO, SWCLK and GND: with the board powered from the Zero, leave the
ST-Link's 3.3V wire off.

### Step 1: the bridge alone

Hold BOOT on the Zero while plugging it in, then:

```sh
cd fw-bridge
cargo build --release
sudo $(which picotool) load -v -x -t elf target/thumbv6m-none-eabi/release/fw-bridge
```

The light turns blue. Then:

```sh
fido2-token -L                     # should list it: vendor 0x1209, product 0x0001
```

With no core attached, `fido2-token -I /dev/hidrawN` fails after about a second
and the light flashes red. That is the expected result for this step.

### Step 2: the core

```sh
cd fw-core
cargo build --release
sudo $(which probe-rs) run --chip STM32F411CEUx target/thumbv7em-none-eabihf/release/fw-core
```

Leave that running; it prints a line per request. In another terminal:

```sh
fido2-token -I /dev/hidrawN        # device info: FIDO_2_0, hmac-secret, clientPin false
fido2-token -S /dev/hidrawN        # set a PIN (4 characters or more)
```

### Step 3: unlock a (throwaway) LUKS volume

```sh
truncate -s 32M /tmp/test.img
cryptsetup luksFormat --type luks2 /tmp/test.img
sudo systemd-cryptenroll --fido2-device=auto /tmp/test.img
```

It asks for the image's passphrase, then the token PIN, then a touch (press
KEY when the LED lights) twice: once to create the credential and once to
derive the key. To unlock:

```sh
sudo /usr/lib/systemd/systemd-cryptsetup attach vomit-test /tmp/test.img - fido2-device=auto
sudo /usr/lib/systemd/systemd-cryptsetup detach vomit-test
```

(On NixOS the binary is under `/run/current-system/systemd/lib/systemd/`.)

If a step fails, the core's log shows the last command and the status it
answered with. That, and the exact error on the PC, is what to look at.

Things met while bringing it up:

* `probe-rs` cannot connect ("JtagNoDeviceConnected") while the core sleeps
  between requests. Hold BOOT0, tap NRST, release BOOT0, then flash.
* A reset keeps the PIN. Unplugging does not: set it again with
  `fido2-token -S`, and enrol again.
* "Interface busy" on the ST-Link means another program has it open.
* After a wrong PIN, the next one is held until the lockout is over (1 s,
  doubling with each wrong PIN, at most 30 s), so the PC may seem to hang
  for a moment. The eighth wrong PIN in a row wipes. If a PC ever says
  "remove and reinsert the token", **don't: unplugging wipes it.**

### The bridge's light

| Colour | Meaning |
| --- | --- |
| Blue | Powered. No program on the host has talked to it yet. |
| Green | Idle. |
| Amber | A request is with the core. |
| Red, one second | The core did not answer. Check the three wires and that it is running. |
| White flash | The host asked the device to identify itself. |

If red and green look swapped, the LED on your board uses the other colour
order.

## The vault

### Where secrets live

| What | Where | Survives reset | Survives power loss | Wiped by |
| --- | --- | --- | --- | --- |
| Master keys A/B, epoch, failure counter | RTC backup registers (80 B) | yes | on VBAT only | tamper pin **in hardware**, firmware |
| Vault: the seed behind the PIN, sealed twice | SRAM the startup code leaves alone | yes | no | firmware |
| Unlocked seed | RAM, for at most 60 s after a correct PIN | no | no | timeout, wrong PIN, reset |

### Two layers

```text
inner        k_pin = Argon2id(pin, salt)
             seed  = ChaCha20-Poly1305(k_pin, nonce = seal_counter, seed)

whole vault  k_e   = master key for epoch e, in the backup registers
             vault = ChaCha20-Poly1305(k_e, device key || sealed seed)
```

* **SRAM without the backup registers is noise.** Even the PIN tag is
  encrypted under the master key, so a RAM dump alone can't be brute-forced.
* **Wrong PINs are counted before they're checked**, in the backup
  registers. A reset can't skip the count or roll it back, and the lockout
  restarts after every reset.
* **Every change is written under a new master key** into the other of two
  buffers, then committed with a single register write. A reset at any point
  leaves one consistent vault.
* **Rotation** does the same with nothing changed, every five minutes, so no
  bit sits still long enough to burn into the RAM.
* **Anything inconsistent wipes:** a bad vault tag, or a failure counter that
  disagrees with its check word.
* **Changing the PIN needs the old one**, entered within the last minute.
* Known-answer tests pin every derivation against
  [`tools/kat.py`](tools/kat.py).

Measured on the F411 (bench firmware): Argon2id with 64 KiB and 3 passes takes
about 4.1 million cycles, 43 ms at 96 MHz.

## Known weak spots

These are understood and not yet dealt with.

* **The STM32F4's readout protection can be glitched**, after which the debug
  port reads both the RAM and the backup registers. Until there is a tamper
  shell that makes reaching the chip destroy the keys, a lab can get in. The
  plan is an STM32U585 (hardware tamper mesh support, real random generator)
  inside a shielded, meshed enclosure.
* **The F411 has no hardware random generator.** The firmware seeds a ChaCha20
  generator from the power-on state of 64 KiB of RAM, ADC noise and timing
  jitter. Better than nothing; not something to bet on.
* **The bridge can interfere.** It cannot read the secrets it carries, but the
  key exchange between host and core is not authenticated (that is how the
  FIDO2 PIN protocol works), so a bridge with malicious firmware could sit in
  the middle of it.
* **The PIN is typed on the host** for now, where a keylogger can see it.
  Entering it on the device is the plan.
* **Reset needs only a touch.** A host that asks for a reset while you expect
  a login prompt gets your touch and wipes the device. The light looks the
  same for both.

## Open decisions

1. **Duress PIN:** none for now.
2. **Cold-boot threshold** for the thermal sensor: needs measuring.

## To do, in order

1. **Tamper shell ("icewall"):** mesh, lid or light sensor and an absolute
   cold threshold, wired-OR'd into the RTC tamper input so the backup
   registers are erased in hardware; rate-of-cooling checks in firmware.
   Until this exists, the debug port is the easy way in.
2. **Power:** LiPo, charger, a low-quiescent regulator, and Stop mode
   between requests so the battery lasts months, not days.
3. **Readout protection**, on the STM32U585. On the F411 level 2 is
   irreversible and known to be glitchable, so the shell matters more there.
4. **PIN on the device** (dial). A long PIN is what makes a stolen RAM dump
   useless: unlike a TPM PIN, which is only a rule the chip enforces, this
   PIN is part of the encryption of the secret, so it must still be guessed
   offline.
5. **Host attestation**, below.
6. **Passkeys** (credentials stored on the device).

## To do: the host may be tampered with (important)

The device cannot tell whether the machine it unlocks has been tampered with.
Planned, not designed in detail yet:

* **Disk unlock: TPM quote attestation.** Not built; the credential flags
  byte leaves room for it. The device sends a nonce; the unlock helper in the
  initrd (not the bootloader) asks the TPM to sign it and returns a TPM2 quote over PCR 7 signed by an attestation key
  enrolled earlier; the core verifies the P-256 signature, nonce and PCR
  value before releasing the secret. PCR 7 only: with lanzaboote and your
  own Secure Boot keys it stays the same across rebuilds and still means
  "booted something you signed". PCRs 4 and 11 change on every rebuild,
  which would mean re-enrolling each time. PCR 7 changes on a dbx update or
  a key change; those need a re-enrol path. The nonce should also cover the
  host's PIN-protocol key, so the attested host is the one that receives
  the secret. Proves the boot chain, not that nothing got in after boot.
  Needs a LUKS2 token plugin on the host and a vendor CTAP command to carry
  the quote. With Microsoft's third-party key in db, an old signed bootloader
  can reproduce PCR 7; enrolling option ROM hashes instead
  (`sbctl enroll-keys --tpm-eventlog`) closes that.

  What attestation can't do, so nobody counts on it for this:
  * **Firmware implants.** The firmware does the measuring. Firmware flashed
    by an attacker (the board's BIOS Flashback button is enough, unless AMD
    Platform Secure Boot is fused on) reports whatever PCR values it likes,
    PCR 0 included. Attestation catches a swapped bootloader, kernel or
    initrd, or Secure Boot turned off; not this.
  * **A broken TPM.** faulTPM-style glitching extracts the whole fTPM,
    attestation key included, and then quotes can be forged. Attestation is
    only as strong as the TPM signing it.
  * **After unlock.** The disk key then sits in the host's RAM; this device
    can't protect it there.
* **Signing: trusted display and confirm on the device**, so the host cannot
  show one thing and sign another.
* **Login:** FIDO2 origin binding already covers it.
* **A policy per credential** (attestation + touch, touch only, ...): the
  flags byte in the credential ID.

## License

GPL-3.0
