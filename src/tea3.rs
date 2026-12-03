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

//! TEA3 (TETRA Encryption Algorithm 3) implementation.
//!
//! TEA3 is a stream cipher used in TETRA for air interface encryption.
//! Note that suspicious cryptographic features were found, and the algorithm
//! may or may not be safe for production use.

/// Lookup table A for state word to new byte conversion.
const TEA3_LUT_A: [u16; 8] = [
    0x92A7, 0xA761, 0x974C, 0x6B8C, 0x29CE, 0x176C, 0x39D4, 0x7463,
];

/// Lookup table B for state word to new byte conversion.
const TEA3_LUT_B: [u16; 8] = [
    0x9D58, 0xA46D, 0x176C, 0x79C4, 0xC62B, 0xB2C9, 0x4D93, 0x2E93,
];

/// S-box for TEA3 non-linear transformations.
///
/// Not a bijection: 0xC2 occurs at both index 0x14 and index 0x9E, and 0xD2 is
/// absent. This reproduces the recovered algorithm and is the non-bijectivity
/// reported for TEA3 -- do not "correct" it.
const TEA3_SBOX: [u8; 256] = [
    0x7D, 0xBF, 0x7B, 0x92, 0xAE, 0x7C, 0xF2, 0x10, 0x5A, 0x0F, 0x61, 0x7A, 0x98, 0x76, 0x07, 0x64,
    0xEE, 0x89, 0xF7, 0xBA, 0xC2, 0x02, 0x0D, 0xE8, 0x56, 0x2E, 0xCA, 0x58, 0xC0, 0xFA, 0x2A, 0x01,
    0x57, 0x6E, 0x3F, 0x4B, 0x9C, 0xDA, 0xA6, 0x5B, 0x41, 0x26, 0x50, 0x24, 0x3E, 0xF8, 0x0A, 0x86,
    0xB6, 0x5C, 0x34, 0xE9, 0x06, 0x88, 0x1F, 0x39, 0x33, 0xDF, 0xD9, 0x78, 0xD8, 0xA8, 0x51, 0xB2,
    0x09, 0xCD, 0xA1, 0xDD, 0x8E, 0x62, 0x69, 0x4D, 0x23, 0x2B, 0xA9, 0xE1, 0x53, 0x94, 0x90, 0x1E,
    0xB4, 0x3B, 0xF9, 0x4E, 0x36, 0xFE, 0xB5, 0xD1, 0xA2, 0x8D, 0x66, 0xCE, 0xB7, 0xC4, 0x60, 0xED,
    0x96, 0x4F, 0x31, 0x79, 0x35, 0xEB, 0x8F, 0xBB, 0x54, 0x14, 0xCB, 0xDE, 0x6B, 0x2D, 0x19, 0x82,
    0x80, 0xAC, 0x17, 0x05, 0xFF, 0xA4, 0xCF, 0xC6, 0x6F, 0x65, 0xE6, 0x74, 0xC8, 0x93, 0xF4, 0x7E,
    0xF3, 0x43, 0x9F, 0x71, 0xAB, 0x9A, 0x0B, 0x87, 0x55, 0x70, 0x0C, 0xAD, 0xCC, 0xA5, 0x44, 0xE7,
    0x46, 0x45, 0x03, 0x30, 0x1A, 0xEA, 0x67, 0x99, 0xDB, 0x4A, 0x42, 0xD7, 0xAA, 0xE4, 0xC2, 0xD5,
    0xF0, 0x77, 0x20, 0xC3, 0x3C, 0x16, 0xB9, 0xE2, 0xEF, 0x6C, 0x3D, 0x1B, 0x22, 0x84, 0x2F, 0x81,
    0x1D, 0xB1, 0x3A, 0xE5, 0x73, 0x40, 0xD0, 0x18, 0xC7, 0x6A, 0x9E, 0x91, 0x48, 0x27, 0x95, 0x72,
    0x68, 0x0E, 0x00, 0xFC, 0xC5, 0x5F, 0xF1, 0xF5, 0x38, 0x11, 0x7F, 0xE3, 0x5E, 0x13, 0xAF, 0x37,
    0xE0, 0x8A, 0x49, 0x1C, 0x21, 0x47, 0xD4, 0xDC, 0xB0, 0xEC, 0x83, 0x28, 0xB8, 0xF6, 0xA7, 0xC9,
    0x63, 0x59, 0xBD, 0x32, 0x85, 0x08, 0xBE, 0xD3, 0xFD, 0x4C, 0x2C, 0xFB, 0xA0, 0xC1, 0x9D, 0xB3,
    0x52, 0x8C, 0x5D, 0x29, 0x6D, 0x04, 0xBC, 0x25, 0x15, 0x8B, 0x12, 0x9B, 0xD6, 0x75, 0xA3, 0x97,
];

/// Number of skip rounds for the first keystream byte.
const TEA3_INITIAL_SKIP_ROUNDS: u32 = 51;

/// Number of skip rounds for subsequent keystream bytes.
const TEA3_SUBSEQUENT_SKIP_ROUNDS: u32 = 19;

/// Expands a 32-bit frame number into a 64-bit IV register value.
#[inline]
#[must_use]
pub fn tea3_expand_iv(frame_number: u32) -> u64 {
    let xorred = frame_number ^ 0xC43A7D51;
    let xorred_rotated = xorred.rotate_left(8);
    let iv = ((frame_number as u64) << 32) | (xorred_rotated as u64);
    iv.rotate_right(8)
}

/// Computes a new byte from a 16-bit state word using the given lookup table.
///
/// Uses bit taps at positions 5,6 for both the low and high bytes,
/// rotating through all 8 bit positions.
#[inline]
fn state_word_to_new_byte(state_word: u16, lut: &[u16; 8]) -> u8 {
    let mut st0 = state_word as u8;
    let mut st1 = (state_word >> 8) as u8;
    let mut out = 0u8;

    for (i, &lut_word) in lut.iter().enumerate() {
        // Taps on bit 5,6 for st0 and bit 5,6 for st1
        let dist = ((st0 >> 5) & 3) | ((st1 >> 3) & 12);
        if lut_word & (1 << dist) != 0 {
            out |= 1 << i;
        }

        // Rotate one position right
        st0 = st0.rotate_right(1);
        st1 = st1.rotate_right(1);
    }

    out
}

/// Reorders bits in a state byte according to TEA3 specification.
#[inline]
fn reorder_state_byte(byte: u8) -> u8 {
    // Bit reordering transformation
    ((byte << 6) & 0x40)
        | ((byte << 1) & 0x20)
        | ((byte << 2) & 0x98)
        | ((byte >> 4) & 0x04)
        | ((byte >> 3) & 0x01)
        | ((byte >> 6) & 0x02)
}

/// Core TEA3 keystream generation function.
///
/// Generates `ks_out.len()` bytes of keystream using the provided IV register
/// and key register states.
#[inline]
pub fn tea3_inner(mut iv_reg: u64, mut key_reg: [u8; 10], ks_out: &mut [u8]) {
    let mut num_skip_rounds = TEA3_INITIAL_SKIP_ROUNDS;

    for ks_byte in ks_out.iter_mut() {
        for _ in 0..num_skip_rounds {
            // Step 1: Derive a non-linear feedback byte through sbox and feed back into key register
            let sbox_out = TEA3_SBOX[(key_reg[7] ^ key_reg[2]) as usize] ^ key_reg[0];
            // Shift key register left by one byte and insert sbox output
            key_reg.copy_within(1..10, 0);
            key_reg[9] = sbox_out;

            // Step 2: Compute 3 bytes derived from current state
            let deriv_byte_12 =
                state_word_to_new_byte(((iv_reg >> 8) & 0xffff) as u16, &TEA3_LUT_A);
            let deriv_byte_56 =
                state_word_to_new_byte(((iv_reg >> 40) & 0xffff) as u16, &TEA3_LUT_B);
            let reord_byte_4 = reorder_state_byte(((iv_reg >> 32) & 0xff) as u8);

            // Step 3: Combine current state with state derived values, and xor in key derived sbox output
            let new_byte = ((iv_reg >> 56) as u8) ^ reord_byte_4 ^ deriv_byte_12 ^ sbox_out;
            let mix_byte = deriv_byte_56;

            // Step 4: Update LFSR: left-shift 8, feed/mix in previously generated bytes
            iv_reg = ((iv_reg << 8) ^ ((mix_byte as u64) << 40)) | (new_byte as u64);
        }

        *ks_byte = (iv_reg >> 56) as u8;
        num_skip_rounds = TEA3_SUBSEQUENT_SKIP_ROUNDS;
    }
}

/// Generates TEA3 keystream.
///
/// # Arguments
///
/// * `ks_out` - Output buffer for the generated keystream
/// * `frame_number` - The TDMA frame number / IV
/// * `key` - The 80-bit (10-byte) encryption key
///
/// # Example
///
/// ```
/// use tetra_crypto_prims::tea3;
///
/// let key = [0u8; 10];
/// let mut keystream = [0u8; 32];
/// tea3::generate(&mut keystream, 0x12345678, &key);
/// ```
pub fn generate(ks_out: &mut [u8], frame_number: u32, key: &[u8; 10]) {
    tea3_inner(tea3_expand_iv(frame_number), *key, ks_out);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from tests.c in MidnightBlueLabs/TETRA_crypto.
    const VECTORS: &[(u32, [u8; 10], [u8; 10])] = &[
        (
            0x11111111,
            [0x00; 10],
            [0x06, 0xA6, 0x58, 0x8C, 0x5D, 0x9A, 0x99, 0x6D, 0xD2, 0x5E],
        ),
        (
            0x01234567,
            [0xA7, 0x98, 0x39, 0xE4, 0xBA, 0x88, 0xEE, 0x54, 0xA0, 0x29],
            [0x02, 0x49, 0x1e, 0xf5, 0x57, 0xc5, 0x1c, 0x17, 0x73, 0x0c],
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
