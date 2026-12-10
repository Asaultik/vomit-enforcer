//! The device's 32-byte secret. Every per-site key is derived from it.

use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SEED_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Seed([u8; SEED_LEN]);

/// Never prints the bytes.
impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed(..)")
    }
}

impl Seed {
    pub fn from_bytes(b: [u8; SEED_LEN]) -> Self {
        Self(b)
    }

    pub fn bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}
