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

//! TEA2 (TETRA Encryption Algorithm 2) implementation.
//!
//! TEA2 is a stream cipher used in TETRA for air interface encryption.

/// Lookup table A for state word to new byte conversion.
const TEA2_LUT_A: [u16; 8] = [
    0x2579, 0x86E5, 0xB6C8, 0x31D6, 0x7394, 0x934D, 0x638E, 0xC68B,
];

/// Lookup table B for state word to new byte conversion.
const TEA2_LUT_B: [u16; 8] = [
    0xD68A, 0x97A1, 0xB2C9, 0x239E, 0x9C71, 0x36E8, 0xC9B2, 0x6CD1,
];

/// S-box for TEA2 non-linear transformations.
const TEA2_SBOX: [u8; 256] = [
    0x62, 0xDA, 0xFD, 0xB6, 0xBB, 0x9C, 0xD8, 0x2A, 0xAB, 0x28, 0x6E, 0x42, 0xE7, 0x1C, 0x78, 0x9E,
    0xFC, 0xCA, 0x81, 0x8E, 0x32, 0x3B, 0xB4, 0xEF, 0x9F, 0x8B, 0xDB, 0x94, 0x0F, 0x9A, 0xA2, 0x96,
    0x1B, 0x7A, 0xFF, 0xAA, 0xC5, 0xD6, 0xBC, 0x24, 0xDF, 0x44, 0x03, 0x09, 0x0B, 0x57, 0x90, 0xBA,
    0x7F, 0x1F, 0xCF, 0x71, 0x98, 0x07, 0xF8, 0xA1, 0x60, 0xF7, 0x52, 0x8D, 0xE5, 0xD7, 0x69, 0x87,
    0x14, 0xED, 0x92, 0xEB, 0xB3, 0x2F, 0xE9, 0x3D, 0xC6, 0x50, 0x5A, 0xA7, 0x45, 0x18, 0x11, 0xC4,
    0xCE, 0xAC, 0xF4, 0x1D, 0x82, 0x54, 0x3E, 0x49, 0xD5, 0xEE, 0x84, 0x35, 0x41, 0x3A, 0xEC, 0x34,
    0x17, 0xE0, 0xC9, 0xFE, 0xE8, 0xCB, 0xE6, 0xAE, 0x68, 0xE2, 0x6B, 0x46, 0xC8, 0x47, 0xB2, 0xE3,
    0x97, 0x10, 0x0E, 0xB8, 0x76, 0x5B, 0xBE, 0xF5, 0xA6, 0x3C, 0x8F, 0xF6, 0xD1, 0xAF, 0xC0, 0x5E,
    0x7E, 0xCD, 0x7C, 0x51, 0x6D, 0x74, 0x2C, 0x16, 0xF2, 0xA5, 0x65, 0x64, 0x58, 0x72, 0x1E, 0xF1,
    0x04, 0xA8, 0x13, 0x53, 0x31, 0xB1, 0x20, 0xD3, 0x75, 0x5F, 0xA4, 0x56, 0x06, 0x8A, 0x8C, 0xD9,
    0x70, 0x12, 0x29, 0x61, 0x4F, 0x4C, 0x15, 0x05, 0xD2, 0xBD, 0x7D, 0x9B, 0x99, 0x83, 0x2B, 0x25,
    0xD0, 0x23, 0x48, 0x3F, 0xB0, 0x2E, 0x0D, 0x0C, 0xC7, 0xCC, 0xB7, 0x5C, 0xF0, 0xBF, 0x2D, 0x4E,
    0x40, 0x39, 0x9D, 0x21, 0x37, 0x77, 0x73, 0x4B, 0x4D, 0x5D, 0xFA, 0xDE, 0x00, 0x80, 0x85, 0x6F,
    0x22, 0x91, 0xDC, 0x26, 0x38, 0xE4, 0x4A, 0x79, 0x6A, 0x67, 0x93, 0xF3, 0xFB, 0x19, 0xA0, 0x7B,
    0xF9, 0x95, 0x89, 0x66, 0xB9, 0xD4, 0xC1, 0xDD, 0x63, 0x33, 0xE1, 0xC3, 0xB5, 0xA3, 0xC2, 0x27,
    0x0A, 0x88, 0xA9, 0x1A, 0x6C, 0x43, 0xEA, 0xAD, 0x30, 0x86, 0x36, 0x59, 0x08, 0x55, 0x01, 0x02,
];

/// Number of skip rounds for the first keystream byte.
const TEA2_INITIAL_SKIP_ROUNDS: u32 = 51;

/// Number of skip rounds for subsequent keystream bytes.
const TEA2_SUBSEQUENT_SKIP_ROUNDS: u32 = 19;

/// Expands a 32-bit frame number into a 64-bit IV register value.
#[inline]
#[must_use]
pub fn tea2_expand_iv(frame_number: u32) -> u64 {
    let xorred = frame_number ^ 0x5A6E3278;
    let xorred_rotated = xorred.rotate_left(8);
    let iv = ((frame_number as u64) << 32) | (xorred_rotated as u64);
    iv.rotate_right(8)
}

/// Computes a new byte from a 16-bit state word using the given lookup table.
///
/// Uses bit taps at positions 1,2 for the low byte and 7,0 for the high byte,
/// rotating through all 8 bit positions.
#[inline]
fn state_word_to_new_byte(state_word: u16, lut: &[u16; 8]) -> u8 {
    let mut st0 = state_word as u8;
    let mut st1 = (state_word >> 8) as u8;
    let mut out = 0u8;

    for (i, &lut_word) in lut.iter().enumerate() {
        // Taps on bit 1,2 for st0 and bit 7,0 for st1
        let dist =
            ((st0 >> 1) & 0x1) | ((st0 >> 1) & 0x2) | ((st1 >> 5) & 0x4) | ((st1 << 3) & 0x8);
        if lut_word & (1 << dist) != 0 {
            out |= 1 << i;
        }

        // Rotate one position right
        st0 = st0.rotate_right(1);
        st1 = st1.rotate_right(1);
    }

    out
}

/// Reorders bits in a state byte according to TEA2 specification.
#[inline]
fn reorder_state_byte(byte: u8) -> u8 {
    // Bit reordering transformation
    ((byte << 6) & 0x40)
        | ((byte << 3) & 0x10)
        | ((byte >> 2) & 0x01)
        | ((byte << 2) & 0x20)
        | ((byte << 3) & 0x80)
        | ((byte >> 4) & 0x02)
        | ((byte >> 3) & 0x08)
        | ((byte >> 5) & 0x04)
}

/// Core TEA2 keystream generation function.
///
/// Generates `ks_out.len()` bytes of keystream using the provided IV register
/// and key register states.
#[inline]
pub fn tea2_inner(mut iv_reg: u64, mut key_reg: [u8; 10], ks_out: &mut [u8]) {
    let mut num_skip_rounds = TEA2_INITIAL_SKIP_ROUNDS;

    for ks_byte in ks_out.iter_mut() {
        for _ in 0..num_skip_rounds {
            // Step 1: Derive a non-linear feedback byte through sbox and feed back into key register
            let sbox_out = TEA2_SBOX[(key_reg[0] ^ key_reg[7]) as usize];
            // Shift key register left by one byte and insert sbox output
            key_reg.copy_within(1..10, 0);
            key_reg[9] = sbox_out;

            // Step 2: Compute 3 bytes derived from current state
            let deriv_byte_01 = state_word_to_new_byte((iv_reg & 0xffff) as u16, &TEA2_LUT_A);
            let deriv_byte_34 =
                state_word_to_new_byte(((iv_reg >> 24) & 0xffff) as u16, &TEA2_LUT_B);
            let reord_byte_5 = reorder_state_byte(((iv_reg >> 40) & 0xff) as u8);

            // Step 3: Combine current state with state derived values, and xor in key derived sbox output
            let new_byte = ((iv_reg >> 56) as u8)
                ^ ((iv_reg >> 16) as u8)
                ^ reord_byte_5
                ^ deriv_byte_01
                ^ sbox_out;
            let mix_byte = deriv_byte_34;

            // Step 4: Update LFSR: left-shift 8, feed/mix in previously generated bytes
            iv_reg = ((iv_reg << 8) ^ ((mix_byte as u64) << 24)) | (new_byte as u64);
        }

        *ks_byte = (iv_reg >> 56) as u8;
        num_skip_rounds = TEA2_SUBSEQUENT_SKIP_ROUNDS;
    }
}

/// Generates TEA2 keystream.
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
/// use tetra_crypto_prims::tea2;
///
/// let key = [0u8; 10];
/// let mut keystream = [0u8; 32];
/// tea2::generate(&mut keystream, 0x12345678, &key);
/// ```
pub fn generate(ks_out: &mut [u8], frame_number: u32, key: &[u8; 10]) {
    tea2_inner(tea2_expand_iv(frame_number), *key, ks_out);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from tests.c in MidnightBlueLabs/TETRA_crypto.
    const VECTORS: &[(u32, [u8; 10], [u8; 10])] = &[
        (
            0x12345678,
            [0x00; 10],
            [0xA7, 0x98, 0x39, 0xE4, 0xBA, 0x88, 0xEE, 0x54, 0xA0, 0x29],
        ),
        (
            0x12345678,
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA],
            [0x64, 0x70, 0x4E, 0xA9, 0xD7, 0xDC, 0x25, 0x60, 0x81, 0x39],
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
