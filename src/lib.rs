//! AES block cipher implementation (FIPS 197).
//!
//! Security note: this crate currently uses table-based S-box lookups, so it is
//! intended as a correctness-focused reference implementation rather than a
//! hardened constant-time software AES. A future production path should prefer
//! hardware-backed AES (for example AES-NI on x86_64 or ARMv8 AES on aarch64)
//! and keep this implementation as the portable fallback for tests and demos.

pub type Block = [u8; 16];
pub type RoundKey = [u8; 16];

mod aes;
mod gf256;
pub mod key_schedule;
mod sbox;
mod state;

pub use aes::{Aes128, Aes192, Aes256};
