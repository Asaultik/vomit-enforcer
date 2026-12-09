//! Crypto core for vomit-enforcer.
//!
//! * [`vault`]: one seed in SRAM behind one PIN (Argon2id +
//!   ChaCha20-Poly1305), sealed again under a rotating master key kept in the
//!   RTC backup registers. Failure counter, self-enforced lockout, wipe.
//! * [`backup`]: layout of the backup registers, behind a trait the firmware
//!   implements.
//!
//! `no_std`, no allocation, no hardware access. The firmware owns the
//! [`vault::Vault`] static, the backup registers, the clock and the
//! randomness, and hands them in.

#![cfg_attr(not(test), no_std)]

pub mod backup;
pub mod kdf;
pub mod seed;
pub mod vault;
