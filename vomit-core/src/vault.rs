//! One seed behind one PIN, in SRAM, under a rotating master key that lives
//! in the backup registers.
//!
//! Two layers:
//!
//! ```text
//! inner        k_pin  = Argon2id(pin, salt)
//!              sealed = ChaCha20-Poly1305(k_pin, nonce = seal_counter, aad = "vomit-enforcer/v2/pin", seed)
//!
//! outer        k_e    = master key for epoch e (backup registers)
//!              buf    = ChaCha20-Poly1305(k_e, nonce = 0, aad = "vomit-enforcer/v2/vault" || e,
//!                                         device_key || PIN record)
//! ```
//!
//! * Without the backup registers, SRAM is noise: not even the PIN tag can be
//!   ground offline. The RTC tamper pin wipes the registers in hardware, so a
//!   glitched CPU can't save the vault.
//! * Every change to the vault is written under a *new* master key into the
//!   other of two buffers, then committed by bumping the epoch (one register
//!   write). A reset at any point leaves one consistent vault. Since every
//!   epoch has its own key, the outer nonce can stay zero.
//! * [`Vault::rotate`] does the same with nothing changed, so every SRAM bit
//!   flips over time and nothing sits still long enough to burn in.
//! * The failure counter lives in the backup registers and is bumped before
//!   the PIN is checked. A reset can't skip or roll it back.
//! * Anything that doesn't add up (bad outer tag, corrupt counter) wipes.
//!
//! Everything the device does for different sites comes from the one seed:
//! per-site keys are derived from it, as on any FIDO2 key.

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use zeroize::{Zeroize, Zeroizing};

use crate::backup::{self, BackupStore};
use crate::kdf::{self, hkdf32_parts, Block, KdfParams, SALT_LEN};
use crate::seed::{Seed, SEED_LEN};

pub use crate::kdf::MAX_PIN_LEN;

/// Least Argon2 memory accepted, in 1 KiB blocks. Use far more on the device.
pub const MIN_BLOCKS: usize = 8;
/// Least entropy [`Vault::init`] accepts, in bytes.
pub const MIN_ENTROPY: usize = 32;
/// Length of [`Vault::device_key`].
pub const DEVICE_KEY_LEN: usize = 32;

const TAG_LEN: usize = 16;
const CTR_LEN: usize = 4;

// The inner layer: device key, then the PIN record.
const DEVICE_KEY_AT: usize = 0;
const USED: usize = DEVICE_KEY_AT + DEVICE_KEY_LEN;
const SALT: usize = USED + 1;
const CTR: usize = SALT + SALT_LEN;
const CT: usize = CTR + CTR_LEN;
const PIN_TAG: usize = CT + SEED_LEN;
const INNER_LEN: usize = PIN_TAG + TAG_LEN;

const PIN_AAD: &[u8] = b"vomit-enforcer/v2/pin";
const VAULT_AAD: &[u8] = b"vomit-enforcer/v2/vault";
const MASTER_INIT: &[u8] = b"vomit-enforcer/v2/master-init";
const MASTER_NEXT: &[u8] = b"vomit-enforcer/v2/master-next";
const DEVICE_KEY: &[u8] = b"vomit-enforcer/v2/device-key";

/// Fixed by the firmware, never stored in RAM where a glitch could change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Wrong PINs in a row before everything is wiped.
    pub max_failures: u32,
    /// Lockout after the first wrong PIN. Doubles with each further one.
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    /// After a correct PIN, [`Vault::set_pin`] may replace it for this long.
    /// Outside it, once a PIN exists, it returns [`Error::Locked`].
    pub change_window_ms: u64,
    pub kdf: KdfParams,
}

impl Config {
    pub const DEFAULT: Config = Config {
        max_failures: 10,
        base_delay_ms: 1_000,
        max_delay_ms: 5 * 60_000,
        change_window_ms: 60_000,
        kdf: KdfParams { passes: 3 },
    };

    pub fn delay_after(&self, failures: u32) -> u64 {
        if failures == 0 {
            return 0;
        }
        let shift = (failures - 1).min(32);
        self.base_delay_ms.saturating_mul(1u64 << shift).min(self.max_delay_ms)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No master key: never initialised, or wiped. Call [`Vault::init`].
    Dead,
    BadPin,
    /// Argon2 couldn't run with the memory given.
    Kdf,
    /// Less than [`MIN_ENTROPY`] bytes given to [`Vault::init`].
    Entropy,
    /// A PIN is set and no correct PIN was entered within the change window.
    Locked,
}

#[derive(Debug)]
pub enum Attempt {
    Unlocked(Seed),
    Wrong {
        attempts_left: u32,
        retry_in_ms: u64,
    },
    /// Still locked out. The PIN was not checked or counted.
    TooSoon {
        retry_in_ms: u64,
    },
    /// Wiped, just now or earlier.
    Wiped,
    /// Less than [`MIN_BLOCKS`] of Argon2 memory passed in. Not counted.
    Misconfigured,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub pin_set: bool,
    pub failures: u32,
    pub epoch: u32,
}

/// The SRAM half of the vault. Plain `repr(C)` bytes, so the firmware can put
/// it in a `static` in a section startup code doesn't clear (survives resets,
/// not power loss). All zeros is a valid "nothing here" state.
#[repr(C)]
pub struct Vault {
    /// Caller's clock (ms). Not secret.
    locked_until_ms: u64,
    /// The PIN may be replaced until then (caller's clock). 0 = closed.
    change_until_ms: u64,
    bufs: [[u8; INNER_LEN]; 2],
    tags: [[u8; TAG_LEN]; 2],
}

type Inner = Zeroizing<[u8; INNER_LEN]>;

fn blank() -> Inner {
    Zeroizing::new([0u8; INNER_LEN])
}

fn pin_nonce(ctr: &[u8]) -> Nonce {
    let mut n = [0u8; 12];
    n[..CTR_LEN].copy_from_slice(ctr);
    n.into()
}

fn vault_aad(epoch: u32) -> [u8; VAULT_AAD.len() + 4] {
    let mut a = [0u8; VAULT_AAD.len() + 4];
    a[..VAULT_AAD.len()].copy_from_slice(VAULT_AAD);
    a[VAULT_AAD.len()..].copy_from_slice(&epoch.to_le_bytes());
    a
}

impl Vault {
    /// All zeros. Not usable until [`Vault::init`].
    pub const fn new() -> Self {
        Self { locked_until_ms: 0, change_until_ms: 0, bufs: [[0; INNER_LEN]; 2], tags: [[0; TAG_LEN]; 2] }
    }

    // ---- outer layer -------------------------------------------------------

    /// Decrypt the active buffer into `out` (caller's buffer, so the
    /// plaintext isn't moved around the stack). `false` = no master key or
    /// tampered SRAM; `out` is zeroed then.
    fn open_into(&self, bkp: &impl BackupStore, out: &mut Inner) -> bool {
        out.zeroize();
        if !backup::is_live(bkp) {
            return false;
        }
        let e = backup::epoch(bkp);
        let k = backup::key(bkp, e);
        let i = (e & 1) as usize;
        out.copy_from_slice(&self.bufs[i]);
        let ok = ChaCha20Poly1305::new(Key::from_slice(&k[..]))
            .decrypt_in_place_detached(&Nonce::default(), &vault_aad(e), &mut out[..], Tag::from_slice(&self.tags[i]))
            .is_ok();
        if !ok {
            out.zeroize();
        }
        ok
    }

    /// Write `inner` under a fresh master key into the other buffer, then
    /// commit by bumping the epoch. `entropy` is mixed into the new key.
    fn seal_next(&mut self, bkp: &mut impl BackupStore, inner: &[u8; INNER_LEN], entropy: &[u8]) {
        let e = backup::epoch(bkp);
        let next = e.wrapping_add(1);
        let k_old = backup::key(bkp, e);
        let k_new = hkdf32_parts(&k_old[..], &[MASTER_NEXT, &next.to_le_bytes(), entropy]);
        drop(k_old);

        // 1. New key into the inactive registers, new ciphertext into the
        //    inactive buffer. Nothing committed yet: a reset here leaves the
        //    old epoch fully intact.
        backup::set_key(bkp, next, &k_new);
        let j = (next & 1) as usize;
        self.bufs[j] = *inner;
        let tag = ChaCha20Poly1305::new(Key::from_slice(&k_new[..]))
            .encrypt_in_place_detached(&Nonce::default(), &vault_aad(next), &mut self.bufs[j])
            .expect("buffer within ChaCha20-Poly1305 limits");
        self.tags[j] = tag.into();
        drop(k_new);

        // 2. Commit: one register write.
        backup::set_epoch(bkp, next);

        // 3. Forget the old epoch.
        self.drop_stale(bkp);
    }

    /// Wipe the inactive key and buffer (left over from a rotation that was
    /// interrupted after committing).
    fn drop_stale(&mut self, bkp: &mut impl BackupStore) {
        let e = backup::epoch(bkp);
        let stale = e.wrapping_add(1);
        backup::clear_key(bkp, stale);
        let j = (stale & 1) as usize;
        self.bufs[j].zeroize();
        self.tags[j].zeroize();
    }

    // ---- lifecycle ---------------------------------------------------------

    /// Factory reset: forget everything, start an empty vault under a master
    /// key derived from `entropy` (at least 32 good bytes in total).
    pub fn init(&mut self, bkp: &mut impl BackupStore, entropy: &[u8]) -> Result<(), Error> {
        if entropy.len() < MIN_ENTROPY {
            return Err(Error::Entropy);
        }
        self.wipe(bkp);
        let k = kdf::hkdf32(entropy, MASTER_INIT);
        backup::set_key(bkp, 0, &k);
        backup::set_epoch(bkp, 0);
        backup::set_failures(bkp, 0);
        self.bufs[0] = [0; INNER_LEN];
        self.bufs[0][DEVICE_KEY_AT..USED].copy_from_slice(&kdf::hkdf32(entropy, DEVICE_KEY)[..]);
        let tag = ChaCha20Poly1305::new(Key::from_slice(&k[..]))
            .encrypt_in_place_detached(&Nonce::default(), &vault_aad(0), &mut self.bufs[0])
            .expect("buffer within ChaCha20-Poly1305 limits");
        self.tags[0] = tag.into();
        // Live only once everything above is in place.
        backup::set_live(bkp);
        Ok(())
    }

    /// Forget everything: backup registers and SRAM. Safe to call from an
    /// interrupt (no allocation, no panics). The vault is dead afterwards.
    pub fn wipe(&mut self, bkp: &mut impl BackupStore) {
        backup::wipe(bkp);
        self.bufs.zeroize();
        self.tags.zeroize();
        self.locked_until_ms = 0;
        self.change_until_ms = 0;
    }

    /// Call once after every reset. Cleans up an interrupted rotation, checks
    /// that SRAM and the backup registers still belong together (wipes if
    /// not), and restarts the lockout so resetting can't skip it.
    /// Returns whether the vault is live.
    pub fn on_boot(&mut self, bkp: &mut impl BackupStore, cfg: &Config, now_ms: u64) -> bool {
        if !backup::is_live(bkp) {
            self.wipe(bkp);
            return false;
        }
        self.drop_stale(bkp);
        if !self.open_into(bkp, &mut blank()) || backup::failures(bkp) >= cfg.max_failures {
            self.wipe(bkp);
            return false;
        }
        self.locked_until_ms = now_ms.saturating_add(cfg.delay_after(backup::failures(bkp)));
        // A reset closes the change window: the clock restarted anyway.
        self.change_until_ms = 0;
        true
    }

    /// Re-encrypt everything under a new master key, so no bit in SRAM or the
    /// backup registers holds still for long. Call every few minutes.
    /// `entropy` can be weak (ADC noise, timer jitter); it's mixed in, not
    /// relied on. Returns false (and wipes) if the vault doesn't open.
    pub fn rotate(&mut self, bkp: &mut impl BackupStore, entropy: &[u8]) -> bool {
        let mut inner = blank();
        if self.open_into(bkp, &mut inner) {
            self.seal_next(bkp, &inner, entropy);
            true
        } else {
            self.wipe(bkp);
            false
        }
    }

    pub fn is_live(&self, bkp: &impl BackupStore) -> bool {
        backup::is_live(bkp)
    }

    pub fn status(&self, bkp: &impl BackupStore) -> Option<Status> {
        let mut inner = blank();
        if !self.open_into(bkp, &mut inner) {
            return None;
        }
        Some(Status { pin_set: inner[USED] != 0, failures: backup::failures(bkp), epoch: backup::epoch(bkp) })
    }

    /// A key that is readable without the PIN for as long as the vault is
    /// live: made at [`Vault::init`], gone at wipe, unrelated to the seed.
    /// For things the device must be able to do while locked, such as
    /// recognising its own credential IDs. It protects nothing by itself.
    pub fn device_key(&self, bkp: &impl BackupStore) -> Option<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        let mut inner = blank();
        if !self.open_into(bkp, &mut inner) {
            return None;
        }
        let mut key = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
        key.copy_from_slice(&inner[DEVICE_KEY_AT..USED]);
        Some(key)
    }

    // ---- the PIN -----------------------------------------------------------

    /// Seal `seed` behind `pin`, replacing any PIN and seed there were.
    ///
    /// Allowed when no PIN is set yet, or within `cfg.change_window_ms` of a
    /// correct PIN; otherwise [`Error::Locked`], before the new PIN is looked
    /// at. To change the PIN and keep the credentials, pass the seed the
    /// correct PIN unlocked. `salt` should be fresh random bytes. `memory` is
    /// Argon2 scratch (1 KiB per block; more is slower to attack).
    #[allow(clippy::too_many_arguments)]
    pub fn set_pin(
        &mut self,
        bkp: &mut impl BackupStore,
        cfg: &Config,
        memory: &mut [Block],
        pin: &[u16],
        seed: &Seed,
        salt: [u8; SALT_LEN],
        entropy: &[u8],
        now_ms: u64,
    ) -> Result<(), Error> {
        let mut inner = blank();
        if !self.open_into(bkp, &mut inner) {
            return Err(Error::Dead);
        }
        if inner[USED] != 0 && now_ms >= self.change_until_ms {
            return Err(Error::Locked);
        }
        if memory.len() < MIN_BLOCKS {
            return Err(Error::Kdf);
        }
        if pin.is_empty() || pin.len() > MAX_PIN_LEN {
            return Err(Error::BadPin);
        }

        // A fresh nonce for every seal, so even a reused salt and PIN never
        // repeat a (key, nonce) pair.
        let ctr = u32::from_le_bytes(inner[CTR..CT].try_into().unwrap()).wrapping_add(1);
        let k = kdf::stretch_pin(pin, &salt, cfg.kdf, memory).map_err(|_| Error::Kdf)?;
        inner[USED] = 1;
        inner[SALT..CTR].copy_from_slice(&salt);
        inner[CTR..CT].copy_from_slice(&ctr.to_le_bytes());
        inner[CT..PIN_TAG].copy_from_slice(seed.bytes());
        let (head, tag_out) = inner.split_at_mut(PIN_TAG);
        let tag = ChaCha20Poly1305::new(Key::from_slice(&k[..]))
            .encrypt_in_place_detached(&pin_nonce(&head[CTR..CT]), PIN_AAD, &mut head[CT..])
            .expect("payload within ChaCha20-Poly1305 limits");
        tag_out.copy_from_slice(&tag);
        drop(k);

        self.seal_next(bkp, &inner, entropy);
        // The new PIN has to be entered before it can be changed again.
        self.change_until_ms = 0;
        Ok(())
    }

    /// Check a PIN. Every call counts as a failure until proven otherwise:
    /// the counter is bumped in the backup registers before the PIN is
    /// looked at, so pulling the power mid-check can't skip it. Too many in
    /// a row wipes everything. A correct PIN resets the count and opens the
    /// change window.
    pub fn attempt(
        &mut self,
        bkp: &mut impl BackupStore,
        cfg: &Config,
        memory: &mut [Block],
        pin: &[u16],
        now_ms: u64,
    ) -> Attempt {
        if !backup::is_live(bkp) {
            self.wipe(bkp);
            return Attempt::Wiped;
        }
        if now_ms < self.locked_until_ms {
            return Attempt::TooSoon { retry_in_ms: self.locked_until_ms - now_ms };
        }
        if memory.len() < MIN_BLOCKS {
            // A firmware bug, not a wrong PIN: don't burn an attempt on it.
            return Attempt::Misconfigured;
        }

        // Count first, so a reset in the middle of checking still counts.
        let failures = backup::failures(bkp).saturating_add(1);
        if failures > cfg.max_failures {
            self.wipe(bkp);
            return Attempt::Wiped;
        }
        backup::set_failures(bkp, failures);
        if backup::failures(bkp) != failures {
            // The write didn't stick. Don't check a PIN we can't count.
            self.wipe(bkp);
            return Attempt::Wiped;
        }

        let mut inner = blank();
        if !self.open_into(bkp, &mut inner) {
            self.wipe(bkp);
            return Attempt::Wiped;
        }
        let hit = check(&inner, cfg, memory, pin);
        inner.zeroize();

        match hit {
            Some(seed) => {
                backup::set_failures(bkp, 0);
                self.locked_until_ms = 0;
                self.change_until_ms = now_ms.saturating_add(cfg.change_window_ms);
                Attempt::Unlocked(seed)
            }
            None if failures >= cfg.max_failures => {
                self.wipe(bkp);
                Attempt::Wiped
            }
            None => {
                // A wrong PIN closes any open change window.
                self.change_until_ms = 0;
                let delay = cfg.delay_after(failures);
                self.locked_until_ms = now_ms.saturating_add(delay);
                Attempt::Wrong { attempts_left: cfg.max_failures - failures, retry_in_ms: delay }
            }
        }
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

/// The seed, if `pin` opens the PIN record.
fn check(inner: &[u8; INNER_LEN], cfg: &Config, memory: &mut [Block], pin: &[u16]) -> Option<Seed> {
    if inner[USED] == 0 {
        return None;
    }
    let salt: [u8; SALT_LEN] = inner[SALT..CTR].try_into().unwrap();
    let k = kdf::stretch_pin(pin, &salt, cfg.kdf, memory).ok()?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&inner[CT..PIN_TAG]);
    ChaCha20Poly1305::new(Key::from_slice(&k[..]))
        .decrypt_in_place_detached(
            &pin_nonce(&inner[CTR..CT]),
            PIN_AAD,
            &mut seed[..],
            Tag::from_slice(&inner[PIN_TAG..]),
        )
        .ok()?;
    Some(Seed::from_bytes(*seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::MemBackup;

    // Cheap KDF so the tests run fast.
    const C: Config = Config {
        max_failures: 3,
        base_delay_ms: 1000,
        max_delay_ms: 3000,
        change_window_ms: 60_000,
        kdf: KdfParams { passes: 1 },
    };
    const PIN: &[u16] = &[5, 5];

    fn mem() -> [Block; 8] {
        [Block::default(); 8]
    }

    fn seed(b: u8) -> Seed {
        Seed::from_bytes([b; 32])
    }

    fn setup() -> (Vault, MemBackup) {
        let mut v = Vault::new();
        let mut b = MemBackup::default();
        v.init(&mut b, b"host randomness, at least 32 bytes of it!").unwrap();
        // The first PIN goes into an empty vault: allowed without one.
        v.set_pin(&mut b, &C, &mut mem(), PIN, &seed(2), [2; 16], b"", 0).unwrap();
        (v, b)
    }

    fn unlocked(a: Attempt) -> Seed {
        match a {
            Attempt::Unlocked(seed) => seed,
            a => panic!("{a:?}"),
        }
    }

    #[test]
    fn unlocks_with_the_pin_only() {
        let (mut v, mut b) = setup();
        assert_eq!(unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 0)).bytes(), &[2; 32]);
        // The length prefix keeps [5, 5] and [5, 5, 0] apart.
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), &[5, 5, 0], 0), Attempt::Wrong { .. }));
    }

    #[test]
    fn device_key_lives_and_dies_with_the_vault() {
        let (mut v, mut b) = setup();
        let key = v.device_key(&b).unwrap();
        assert_ne!(*key, [0; 32]);
        // Unchanged by PIN changes, wrong PINs and rotation.
        unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 0));
        v.set_pin(&mut b, &C, &mut mem(), &[7], &seed(2), [3; 16], b"", 0).unwrap();
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), &[9], 0), Attempt::Wrong { .. }));
        assert!(v.rotate(&mut b, b"noise"));
        assert_eq!(*v.device_key(&b).unwrap(), *key);
        v.wipe(&mut b);
        assert!(v.device_key(&b).is_none());
        // A new vault gets a new one.
        v.init(&mut b, b"other randomness, also at least 32 bytes").unwrap();
        assert_ne!(*v.device_key(&b).unwrap(), *key);
        assert!(Vault::new().device_key(&MemBackup::default()).is_none());
    }

    #[test]
    fn nothing_readable_in_sram() {
        let (v, _) = setup();
        let raw: &[u8] =
            unsafe { core::slice::from_raw_parts(&v as *const Vault as *const u8, core::mem::size_of::<Vault>()) };
        assert!(!raw.windows(8).any(|w| w == [2u8; 8]));
    }

    #[test]
    fn sram_alone_is_useless() {
        let (mut v, mut b) = setup();
        // Lose the backup registers (tamper pin): SRAM can't be opened.
        backup::wipe(&mut b);
        assert!(v.status(&b).is_none());
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, 0), Attempt::Wiped));
    }

    #[test]
    fn throttles_then_wipes() {
        let (mut v, mut b) = setup();
        assert!(matches!(
            v.attempt(&mut b, &C, &mut mem(), &[1], 0),
            Attempt::Wrong { attempts_left: 2, retry_in_ms: 1000 }
        ));
        // Locked out: not checked, not counted, even with the right PIN.
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, 500), Attempt::TooSoon { retry_in_ms: 500 }));
        assert_eq!(v.status(&b).unwrap().failures, 1);
        assert!(matches!(
            v.attempt(&mut b, &C, &mut mem(), &[2], 1000),
            Attempt::Wrong { attempts_left: 1, retry_in_ms: 2000 }
        ));
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), &[3], 3000), Attempt::Wiped));
        assert!(!v.is_live(&b));
        assert!(b.0.iter().all(|&w| w == 0));
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, 10_000), Attempt::Wiped));
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), PIN, &seed(1), [0; 16], b"", 0), Err(Error::Dead));
    }

    #[test]
    fn success_resets_counter() {
        let (mut v, mut b) = setup();
        v.attempt(&mut b, &C, &mut mem(), &[1], 0);
        v.attempt(&mut b, &C, &mut mem(), &[2], 1000);
        unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 3000));
        assert_eq!(v.status(&b).unwrap().failures, 0);
    }

    #[test]
    fn reset_mid_check_still_counts() {
        let (mut v, mut b) = setup();
        // The bump happens before the check, so after a wrong attempt and a
        // reboot the lockout starts over.
        v.attempt(&mut b, &C, &mut mem(), &[1], 0);
        assert!(v.on_boot(&mut b, &C, 0));
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, 10), Attempt::TooSoon { .. }));
        unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 1000));
    }

    #[test]
    fn corrupt_counter_wipes() {
        let (mut v, mut b) = setup();
        b.0[18] = 0; // failures
        b.0[19] = 0; // check word now disagrees
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, 0), Attempt::Wiped));
    }

    #[test]
    fn rotation_changes_every_byte_and_keeps_data() {
        let (mut v, mut b) = setup();
        let e0 = b.0[17];
        let before = v.bufs;
        assert!(v.rotate(&mut b, b"adc noise"));
        assert_eq!(b.0[17], e0 + 1);
        // The live buffer moved and the old one is gone.
        assert!(v.bufs[(e0 & 1) as usize].iter().all(|&x| x == 0));
        let live = v.bufs[((e0 + 1) & 1) as usize];
        let differing = live.iter().zip(before[(e0 & 1) as usize].iter()).filter(|(a, b)| a != b).count();
        assert!(differing > INNER_LEN * 9 / 10);
        unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 0));
    }

    #[test]
    fn interrupted_rotation_recovers() {
        // A reset after the new key and buffer were written but before the
        // epoch commit leaves junk on the inactive side. on_boot clears it
        // and the old epoch keeps working.
        let (mut v, mut b) = setup();
        let next = ((b.0[17] + 1) & 1) as usize;
        v.bufs[next] = [0xAA; INNER_LEN];
        for w in if next == 0 { 1..9 } else { 9..17 } {
            b.0[w] = 0xdead_beef;
        }
        assert!(v.on_boot(&mut b, &C, 0));
        assert!(v.bufs[next].iter().all(|&x| x == 0));
        assert!((if next == 0 { 1..9 } else { 9..17 }).all(|w| b.0[w] == 0));
        unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, 0));
    }

    #[test]
    fn tampered_sram_wipes() {
        let (mut v, mut b) = setup();
        let i = (b.0[17] & 1) as usize;
        v.bufs[i][50] ^= 1;
        assert!(!v.on_boot(&mut b, &C, 0));
        assert!(!v.is_live(&b));
    }

    #[test]
    fn changing_the_pin_needs_the_old_one_first() {
        let (mut v, mut b) = setup();
        let late = C.change_window_ms + 1;
        // Refused before the new PIN is even looked at: no PIN oracle, no
        // overwriting without the PIN.
        for guess in 0..20u16 {
            let r = v.set_pin(&mut b, &C, &mut mem(), &[guess], &seed(0), [2; 16], b"", late);
            assert_eq!(r, Err(Error::Locked));
        }
        assert_eq!(v.status(&b).unwrap().failures, 0);

        let s = unlocked(v.attempt(&mut b, &C, &mut mem(), PIN, late));
        v.set_pin(&mut b, &C, &mut mem(), &[7], &s, [9; 16], b"", late).unwrap();
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), PIN, late), Attempt::Wrong { .. }));
        assert_eq!(unlocked(v.attempt(&mut b, &C, &mut mem(), &[7], late + 1000)).bytes(), &[2; 32]);

        // The window closes on a wrong PIN, on a reset, and after one change.
        v.set_pin(&mut b, &C, &mut mem(), &[8], &s, [9; 16], b"", late + 1000).unwrap();
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[9], &s, [9; 16], b"", late + 1000), Err(Error::Locked));
        unlocked(v.attempt(&mut b, &C, &mut mem(), &[8], late + 1000));
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), &[1], late + 1000), Attempt::Wrong { .. }));
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[9], &s, [9; 16], b"", late + 2000), Err(Error::Locked));
        unlocked(v.attempt(&mut b, &C, &mut mem(), &[8], late + 2000));
        assert!(v.on_boot(&mut b, &C, 0));
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[9], &s, [9; 16], b"", 0), Err(Error::Locked));
    }

    #[test]
    fn set_pin_rules() {
        let mut v = Vault::new();
        let mut b = MemBackup::default();
        v.init(&mut b, &[7; 32]).unwrap();
        assert!(!v.status(&b).unwrap().pin_set);
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[], &seed(1), [0; 16], b"", 0), Err(Error::BadPin));
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[1; 33], &seed(1), [0; 16], b"", 0), Err(Error::BadPin));
        let mut small = [Block::default(); 4];
        assert_eq!(v.set_pin(&mut b, &C, &mut small, &[1], &seed(1), [0; 16], b"", 0), Err(Error::Kdf));
        v.set_pin(&mut b, &C, &mut mem(), &[1], &seed(1), [0; 16], b"", 0).unwrap();
        assert!(v.status(&b).unwrap().pin_set);
    }

    #[test]
    fn pin_seal_known_answer() {
        // tools/kat.py seal_pin([5,5], salt 02*16, ctr 1, seed 02*32, m=8, t=1)
        let mut v = Vault::new();
        let mut b = MemBackup::default();
        v.init(&mut b, &[7; 32]).unwrap();
        v.set_pin(&mut b, &C, &mut mem(), PIN, &seed(2), [2; 16], b"", 0).unwrap();
        let mut inner = blank();
        assert!(v.open_into(&b, &mut inner));
        let hex: String = inner[CT..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, KAT_PIN_SEAL);
    }

    // Same value as "pin seal" in tools/kat.py.
    const KAT_PIN_SEAL: &str =
        "b9a32aaa267fa64b57ed0b03ca2fdc762758727a9c8252f5277991b95240141d4954587cb96e58f804782e29d4128eed";

    #[test]
    fn misuse_is_not_counted() {
        let (mut v, mut b) = setup();
        let mut small = [Block::default(); 4];
        assert!(matches!(v.attempt(&mut b, &C, &mut small, PIN, 0), Attempt::Misconfigured));
        assert_eq!(v.status(&b).unwrap().failures, 0);
        assert_eq!(Vault::new().init(&mut MemBackup::default(), &[0; 31]), Err(Error::Entropy));
    }

    #[test]
    fn uninitialised_is_dead() {
        let mut v = Vault::new();
        let mut b = MemBackup::default();
        assert!(!v.on_boot(&mut b, &C, 0));
        assert_eq!(v.set_pin(&mut b, &C, &mut mem(), &[1], &seed(1), [0; 16], b"", 0), Err(Error::Dead));
        assert!(matches!(v.attempt(&mut b, &C, &mut mem(), &[1], 0), Attempt::Wiped));
    }
}
