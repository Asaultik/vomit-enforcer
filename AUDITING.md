# Auditing vomit-enforcer

A guide for reading the code with suspicion. It says what must be true, where
that is enforced, and which test shows it. If you find a claim here that the
code does not back up, that is a bug.

## What is trusted

```
host ──USB──► bridge (RP2040) ──UART──► core (STM32F411)
untrusted     untrusted, no secrets     trusted: everything below
```

Only the core holds secrets. Every byte reaching it is treated as hostile,
including what the bridge sends. So the code that matters is:

| Crate | Lines | Role |
| --- | --- | --- |
| `vomit-core` | ~1000 | the vault: one seed behind one PIN, failure counter, wipe |
| `vomit-ctap` | ~2200 | CBOR parsing, the CTAP2 commands, credentials, the core's main loop |
| `vomit-link/src/frame.rs` | ~280 | the UART frame decoder the core runs |
| `fw-core/src/main.rs` | ~280 | hardware glue: UART, button, backup registers, entropy |

`vomit-link`'s `ctaphid.rs` and `bridge.rs`, `fw-bridge`, `sim` and the
`tests` folder are outside the trust boundary. A bug there can break
things, but should not leak a secret.

About half of each file is tests, at the bottom.

## Reading order

1. **`vomit-core/src/backup.rs`.** The 20 battery-backed registers: master
   keys, epoch, failure counter. Short.
2. **`vomit-core/src/kdf.rs`.** Argon2id for the PIN, HKDF for everything
   else.
3. **`vomit-core/src/vault.rs`.** The heart. Read the module comment first,
   then `attempt` and `set_pin`.
4. **`vomit-ctap/src/cbor.rs`.** The parser hostile input meets first.
5. **`vomit-ctap/src/cred.rs`.** How a credential ID becomes a key.
6. **`vomit-ctap/src/authenticator.rs`.** The CTAP2 commands. `handle` is the
   entry point; `authorize` decides whether a request may use the seed.
7. **`vomit-ctap/src/serve.rs`.** The core's main loop: frames in, replies
   out, waiting for a touch.
8. **`vomit-link/src/frame.rs`**, then **`fw-core/src/main.rs`**.

## What must hold

| Claim | Enforced in | Shown by |
| --- | --- | --- |
| A wrong PIN is counted before it is checked, so pulling power mid-check doesn't help | `Vault::attempt` | `reset_mid_check_still_counts` |
| Eight wrong PINs in a row wipe everything | `Vault::attempt` | `throttles_then_wipes` (with 3) |
| A lockout follows each wrong PIN, and a reset restarts it | `Vault::attempt`, `Vault::on_boot` | `a_reset_does_not_shorten_a_lockout` |
| A PIN sent during a lockout waits for it to end instead of being refused, because hosts answer "blocked" with "unplug it" | `Authenticator::try_pin` | `a_pin_typed_during_a_lockout_waits_instead_of_saying_blocked` |
| SRAM without the backup registers reveals nothing, not even something to brute-force | the outer seal in `vault.rs` | `sram_alone_is_useless`, `nothing_readable_in_sram` |
| A changed byte in the vault wipes it | `Vault::on_boot`, `open_into` | `tampered_sram_wipes` |
| A failure counter that disagrees with its check word wipes | `backup::failures` | `corrupt_counter_wipes` |
| A reset at any point leaves one consistent vault | `Vault::seal_next` | `interrupted_rotation_recovers` |
| Replacing the PIN needs the old one, entered within the last minute | `Vault::set_pin` | `changing_the_pin_needs_the_old_one_first` |
| The seed is in RAM for at most 60 s after a correct PIN | `Authenticator::tick` | `the_unlocked_seed_is_dropped_when_its_time_is_up` |
| Nothing uses the seed without proof of the PIN | `Authenticator::authorize` | `tests/` (both clients) |
| Without the PIN, the device only answers "is this credential ID mine?", with no signature | `Authenticator::probe` | `a_locked_device_recognises_its_credentials_and_no_more` |
| The disk secret (`hmac-secret`) always needs a touch | `get_assertion` | `test_enroll_then_unlock` in `tests/test_libfido2.py` |
| A credential ID from another device or site, or with unknown flags, is refused | `cred::open`, `cred::recognise` | `bound_to_seed_and_relying_party`, `unknown_flags_are_refused` |
| No input crashes the core | `cbor.rs` bounds checks, `frame.rs` | `hostile_input_never_panics`, `random_bytes_never_panic` |
| A crash resets the chip and the stack is overwritten at boot, so no unlocked seed survives one | `fw-core`: panic and fault handlers, `paint-stack` | read it; can't be tested on a PC |
| Every derivation matches an independent implementation | `vault.rs`, `kdf.rs` | `tools/kat.py --check` |

## Known weak spots

The README lists them: glitchable readout protection on the F411, no hardware
random generator, a bridge that could sit in the middle of the PIN key
exchange, and the PIN being typed on the host for now.

## Running everything

```sh
cargo test --workspace
cargo build -p vomit-sim && python3 -m unittest discover -s tests
python3 tools/kat.py --check
```
