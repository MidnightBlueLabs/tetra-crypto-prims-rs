// Copyright 2025, Wouter Bokslag / Midnight Blue.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TETRA cryptographic algorithms.
//!
//! Native Rust implementations of the TETRA air interface ciphers (TEA1, TEA2,
//! TEA3) and of the TAA1 authentication and key management primitives, which are
//! built on the HURDLE block cipher.
//!
//! Main components offered:
//! * **TAA1** suite of algorithms is a collection of authentication, key
//!   distribution, remote enable/disable and identity encryption functions.
//! * **TEA1** can be used for air interface encryption, but was deliberately
//!   weakened and offers roughly 32 bits of effective key strength, regardless
//!   of its 80-bit key.
//! * **TEA2** was developed for European government use, and seems secure,
//!   although its use is generally restricted to certain audiences.
//! * **TEA3** holds up to scrutiny so far but contains suspicious cryptographic
//!   structures (a non-bijective S-box and weaker structure of the key register)
//! * **HURDLE** is a 64-bit block cipher from the 1990s, used here in the CBC and
//!   ciphertext-stealing constructions fixed by the TETRA standard
//!
//!
//! # Features
//!
//! The `tea1`, `tea2` and `tea3` features (all on by default) each compile in one
//! air interface encryption algorithm. TAA1 and HURDLE are always available.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "tea2")] {
//! use tetra_crypto_prims::tea2;
//!
//! let key = [0u8; 10];
//! let mut keystream = [0u8; 10];
//! tea2::generate(&mut keystream, 0x12345678, &key);
//! assert_eq!(keystream[0], 0xA7);
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod hurdle;
pub mod taa1;
#[cfg(feature = "tea1")]
pub mod tea1;
#[cfg(feature = "tea2")]
pub mod tea2;
#[cfg(feature = "tea3")]
pub mod tea3;

/// Returned by an unsealing operation when the recovered plaintext fails its
/// redundancy check.
///
/// The TAA1 sealing primitives embed check bytes in the plaintext before
/// encryption. A mismatch after decryption means either that the wrong key was
/// used or that the sealed value was modified in transit. The recovered bytes
/// are not returned, because they are not trustworthy key material; use the
/// corresponding `*_unsafe` function if you need them anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ManipulationError;

impl core::fmt::Display for ManipulationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("sealed value failed its manipulation check")
    }
}

impl core::error::Error for ManipulationError {}
