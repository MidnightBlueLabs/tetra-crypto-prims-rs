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

//! TEA1 (TETRA Encryption Algorithm 1) implementation.
//!
//! TEA1 is a stream cipher used in TETRA for air interface encryption.
//! Note that it was intentionally weakened to offer only 32 bits of security, and is thus unsafe for use.

/// Lookup table A for state word to new byte conversion.
const TEA1_LUT_A: [u16; 8] = [
    0xDA86, 0x85E9, 0x29B5, 0x2BC6, 0x8C6B, 0x974C, 0xC671, 0x93E2,
];

/// Lookup table B for state word to new byte conversion.
const TEA1_LUT_B: [u16; 8] = [
    0x85D6, 0x791A, 0xE985, 0xC671, 0x2B9C, 0xEC92, 0xC62B, 0x9C47,
];

/// S-box for TEA1 non-linear transformations.
const TEA1_SBOX: [u8; 256] = [
    0x9B, 0xF8, 0x3B, 0x72, 0x75, 0x62, 0x88, 0x22, 0xFF, 0xA6, 0x10, 0x4D, 0xA9, 0x97, 0xC3, 0x7B,
    0x9F, 0x78, 0xF3, 0xB6, 0xA0, 0xCC, 0x17, 0xAB, 0x4A, 0x41, 0x8D, 0x89, 0x25, 0x87, 0xD3, 0xE3,
    0xCE, 0x47, 0x35, 0x2C, 0x6D, 0xFC, 0xE7, 0x6A, 0xB8, 0xB7, 0xFA, 0x8B, 0xCD, 0x74, 0xEE, 0x11,
    0x23, 0xDE, 0x39, 0x6C, 0x1E, 0x8E, 0xED, 0x30, 0x73, 0xBE, 0xBB, 0x91, 0xCA, 0x69, 0x60, 0x49,
    0x5F, 0xB9, 0xC0, 0x06, 0x34, 0x2A, 0x63, 0x4B, 0x90, 0x28, 0xAC, 0x50, 0xE4, 0x6F, 0x36, 0xB0,
    0xA4, 0xD2, 0xD4, 0x96, 0xD5, 0xC9, 0x66, 0x45, 0xC5, 0x55, 0xDD, 0xB2, 0xA1, 0xA8, 0xBF, 0x37,
    0x32, 0x2B, 0x3E, 0xB5, 0x5C, 0x54, 0x67, 0x92, 0x56, 0x4C, 0x20, 0x6B, 0x42, 0x9D, 0xA7, 0x58,
    0x0E, 0x52, 0x68, 0x95, 0x09, 0x7F, 0x59, 0x9C, 0x65, 0xB1, 0x64, 0x5E, 0x4F, 0xBA, 0x81, 0x1C,
    0xC2, 0x0C, 0x02, 0xB4, 0x31, 0x5B, 0xFD, 0x1D, 0x0A, 0xC8, 0x19, 0x8F, 0x83, 0x8A, 0xCF, 0x33,
    0x9E, 0x3A, 0x80, 0xF2, 0xF9, 0x76, 0x26, 0x44, 0xF1, 0xE2, 0xC4, 0xF5, 0xD6, 0x51, 0x46, 0x07,
    0x14, 0x61, 0xF4, 0xC1, 0x24, 0x7A, 0x94, 0x27, 0x00, 0xFB, 0x04, 0xDF, 0x1F, 0x93, 0x71, 0x53,
    0xEA, 0xD8, 0xBD, 0x3D, 0xD0, 0x79, 0xE6, 0x7E, 0x4E, 0x9A, 0xD7, 0x98, 0x1B, 0x05, 0xAE, 0x03,
    0xC7, 0xBC, 0x86, 0xDB, 0x84, 0xE8, 0xD1, 0xF7, 0x16, 0x21, 0x6E, 0xE5, 0xCB, 0xA3, 0x1A, 0xEC,
    0xA2, 0x7D, 0x18, 0x85, 0x48, 0xDA, 0xAA, 0xF0, 0x08, 0xC6, 0x40, 0xAD, 0x57, 0x0D, 0x29, 0x82,
    0x7C, 0xE9, 0x8C, 0xFE, 0xDC, 0x0F, 0x2D, 0x3C, 0x2E, 0xF6, 0x15, 0x2F, 0xAF, 0xE1, 0xEB, 0x3F,
    0x99, 0x43, 0x13, 0x0B, 0xE0, 0xA5, 0x12, 0x77, 0x5D, 0xB3, 0x38, 0xD9, 0xEF, 0x5A, 0x01, 0x70,
];

/// Number of skip rounds for the first keystream byte.
const TEA1_INITIAL_SKIP_ROUNDS: u32 = 54;

/// Number of skip rounds for subsequent keystream bytes.
const TEA1_SUBSEQUENT_SKIP_ROUNDS: u32 = 19;

/// Expands a 32-bit short IV into a 64-bit IV register value.
#[inline]
#[must_use]
pub fn tea1_expand_iv(short_iv: u32) -> u64 {
    let xorred = short_iv ^ 0x96724FA1;
    let xorred_rotated = xorred.rotate_left(8);
    let iv = ((short_iv as u64) << 32) | (xorred_rotated as u64);
    iv.rotate_right(8)
}

/// Computes a new byte from a 16-bit state word using the given lookup table.
///
/// Uses bit taps at positions 7,0 for the low byte and 1,2 for the high byte,
/// rotating through all 8 bit positions.
#[inline]
fn state_word_to_new_byte(state_word: u16, lut: &[u16; 8]) -> u8 {
    let mut st0 = state_word as u8;
    let mut st1 = (state_word >> 8) as u8;
    let mut out = 0u8;

    for (i, &lut_word) in lut.iter().enumerate() {
        // Taps on bit 7,0 for st0 and bit 1,2 for st1
        let dist = ((st0 >> 7) & 1) | ((st0 << 1) & 2) | (((st1 as u16) << 1) & 12) as u8;
        if lut_word & (1 << dist) != 0 {
            out |= 1 << i;
        }

        // Rotate one position right
        st0 = st0.rotate_right(1);
        st1 = st1.rotate_right(1);
    }

    out
}

/// Reorders bits in a state byte according to TEA1 specification.
#[inline]
fn reorder_state_byte(byte: u8) -> u8 {
    // Bit reordering transformation
    ((byte << 6) & 0x40)
        | ((byte << 1) & 0x20)
        | ((byte << 2) & 0x08)
        | ((byte >> 3) & 0x14)
        | ((byte >> 2) & 0x01)
        | ((byte >> 5) & 0x02)
        | ((byte << 4) & 0x80)
}

/// Initializes the 32-bit key register from a 10-byte key.
#[inline]
#[must_use]
pub fn init_key_register(key: &[u8; 10]) -> u32 {
    let mut result = 0u32;
    for &key_byte in key {
        let idx = ((result >> 24) ^ (result) ^ (key_byte as u32)) as u8;
        result = (result << 8) | (TEA1_SBOX[idx as usize] as u32);
    }
    result
}

/// Core TEA1 keystream generation function.
///
/// Generates `num_ks_bytes` of keystream into `ks_out` using the provided
/// IV register and key register states.
#[inline]
pub fn tea1_inner(mut iv_reg: u64, mut key_reg: u32, ks_out: &mut [u8]) {
    let mut num_skip_rounds = TEA1_INITIAL_SKIP_ROUNDS;

    for ks_byte in ks_out.iter_mut() {
        for _ in 0..num_skip_rounds {
            // Step 1: Derive a non-linear feedback byte through sbox and feed back into key register
            let sbox_idx = ((key_reg >> 24) ^ key_reg) as u8;
            let sbox_out = TEA1_SBOX[sbox_idx as usize];
            key_reg = (key_reg << 8) | (sbox_out as u32);

            // Step 2: Compute 3 bytes derived from current state
            let deriv_byte_12 =
                state_word_to_new_byte(((iv_reg >> 8) & 0xffff) as u16, &TEA1_LUT_A);
            let deriv_byte_56 =
                state_word_to_new_byte(((iv_reg >> 40) & 0xffff) as u16, &TEA1_LUT_B);
            let reord_byte_4 = reorder_state_byte(((iv_reg >> 32) & 0xff) as u8);

            // Step 3: Combine current state with state derived values, and xor in key derived sbox output
            let new_byte = deriv_byte_56 ^ ((iv_reg >> 56) as u8) ^ reord_byte_4 ^ sbox_out;
            let mix_byte = deriv_byte_12;

            // Step 4: Update LFSR: left-shift 8, feed/mix in previously generated bytes
            iv_reg = ((iv_reg << 8) ^ ((mix_byte as u64) << 32)) | (new_byte as u64);
        }

        *ks_byte = (iv_reg >> 56) as u8;
        num_skip_rounds = TEA1_SUBSEQUENT_SKIP_ROUNDS;
    }
}

/// Generates TEA1 keystream.
///
/// # Arguments
///
/// * `ks_out` - Output buffer for the generated keystream
/// * `frame_number` - The TDMA frame number used as IV
/// * `key` - The 80-bit (10-byte) encryption key
///
/// # Example
///
/// ```
/// use tetra_crypto_prims::tea1;
///
/// let key = [0u8; 10];
/// let mut keystream = [0u8; 32];
/// tea1::generate(&mut keystream, 0x12345678, &key);
/// ```
pub fn generate(ks_out: &mut [u8], frame_number: u32, key: &[u8; 10]) {
    tea1_inner(tea1_expand_iv(frame_number), init_key_register(key), ks_out);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from tests.c in MidnightBlueLabs/TETRA_crypto.
    const VECTORS: &[(u32, [u8; 10], [u8; 10])] = &[
        (
            0x11111111,
            [0x00; 10],
            [0xd3, 0x3f, 0xd8, 0xa6, 0x05, 0xa0, 0xa1, 0xbb, 0x90, 0x23],
        ),
        (
            0x01234567,
            [0xA7, 0x98, 0x39, 0xE4, 0xBA, 0x88, 0xEE, 0x54, 0xA0, 0x29],
            [0x1d, 0xec, 0x9c, 0x7e, 0xc6, 0x22, 0x3d, 0x87, 0xc2, 0xcc],
        ),
    ];

    #[test]
    fn reference_vectors() {
        for (frame_number, key, expected) in VECTORS {
            let mut ks = [0u8; 10];
            generate(&mut ks, *frame_number, key);
            assert_eq!(ks, *expected);
        }
    }
}
