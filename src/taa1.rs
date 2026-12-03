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

//! TAA1 (TETRA Authentication Algorithm 1) primitives.
//!
//! This module implements the TA and TB primitives defined in ETSI EN 300 392-7
//! for TETRA authentication, key derivation, and sealing functionality.

use crate::ManipulationError;
use crate::hurdle::{self, HURDLE_INV_SBOX, HURDLE_SBOX, HurdleCtx};

// ============================================================================
// Transformation Functions
// ============================================================================

/// Transforms an 80-bit (10-byte) buffer to 120 bits (15 bytes).
#[inline]
#[must_use]
fn transform_80_to_120(input: &[u8; 10]) -> [u8; 15] {
    [
        input[0].wrapping_add(input[9]),
        input[0],
        input[9],
        input[1].wrapping_add(input[8]),
        input[1],
        input[8],
        input[2].wrapping_add(input[7]),
        input[2],
        input[7],
        input[3].wrapping_add(input[6]),
        input[3],
        input[6],
        input[4].wrapping_add(input[5]),
        input[4],
        input[5],
    ]
}

/// Transforms an 80-bit (10-byte) buffer to 128 bits (16 bytes).
#[inline]
#[must_use]
fn transform_80_to_128(input: &[u8; 10]) -> [u8; 16] {
    let expanded = transform_80_to_120(input);
    let check_byte = expanded[0] ^ expanded[3] ^ expanded[6] ^ expanded[9] ^ expanded[12];
    [
        check_byte,
        expanded[0],
        expanded[1],
        expanded[2],
        expanded[3],
        expanded[4],
        expanded[5],
        expanded[6],
        expanded[7],
        expanded[8],
        expanded[9],
        expanded[10],
        expanded[11],
        expanded[12],
        expanded[13],
        expanded[14],
    ]
}

/// Transforms an 80-bit (10-byte) buffer to 120 bits (15 bytes) - alternate version.
#[inline]
#[must_use]
fn transform_80_to_120_alt(input: &[u8; 10]) -> [u8; 15] {
    [
        input[0],
        input[1],
        input[0] ^ input[1],
        input[2],
        input[3],
        input[2] ^ input[3],
        input[4],
        input[5],
        input[4] ^ input[5],
        input[6],
        input[7],
        input[6] ^ input[7],
        input[8],
        input[9],
        input[8] ^ input[9],
    ]
}

/// Transforms an 80-bit (10-byte) buffer to 128 bits (16 bytes) - alternate version.
#[inline]
#[must_use]
fn transform_80_to_128_alt(input: &[u8; 10]) -> [u8; 16] {
    let expanded = transform_80_to_120_alt(input);
    let check_byte = expanded[2]
        .wrapping_add(expanded[5])
        .wrapping_add(expanded[8])
        .wrapping_add(expanded[11])
        .wrapping_add(expanded[14]);
    [
        expanded[0],
        expanded[1],
        expanded[2],
        expanded[3],
        expanded[4],
        expanded[5],
        expanded[6],
        expanded[7],
        expanded[8],
        expanded[9],
        expanded[10],
        expanded[11],
        expanded[12],
        expanded[13],
        expanded[14],
        check_byte,
    ]
}

/// Transforms an 88-bit (11-byte) buffer to 120 bits (15 bytes).
#[inline]
#[must_use]
fn transform_88_to_120(input: &[u8; 11]) -> [u8; 15] {
    [
        input[0],
        input[1],
        input[0] ^ input[1],
        input[2],
        input[3],
        input[4],
        input[2] ^ input[3] ^ input[4],
        input[5],
        input[6],
        input[7],
        input[5] ^ input[6] ^ input[7],
        input[8],
        input[9],
        input[10],
        input[8] ^ input[9] ^ input[10],
    ]
}

/// Transforms a 120-bit (15-byte) buffer to 88 bits (11 bytes).
#[inline]
#[must_use]
fn transform_120_to_88(input: &[u8; 15]) -> [u8; 11] {
    [
        input[0], input[1], input[3], input[4], input[5], input[7], input[8], input[9], input[11],
        input[12], input[13],
    ]
}

/// Transforms a 120-bit (15-byte) buffer to 80 bits (10 bytes) - alternate version.
#[inline]
#[must_use]
fn transform_120_to_80_alt(input: &[u8; 15]) -> [u8; 10] {
    [
        input[0], input[1], input[3], input[4], input[6], input[7], input[9], input[10], input[12],
        input[13],
    ]
}

/// Identity transformation using HURDLE S-box.
#[inline]
#[must_use]
fn transform_identity(input: &[u8; 3]) -> [u8; 3] {
    let idx0 = (input[1].wrapping_add(input[0]) << 1).wrapping_sub(input[2]);
    let idx1 = (input[2].wrapping_add(input[0]) << 1).wrapping_sub(input[1]);
    let idx2 = (input[2].wrapping_add(input[1]) << 1).wrapping_sub(input[0]);

    [
        HURDLE_SBOX[idx0 as usize],
        HURDLE_SBOX[idx1 as usize],
        HURDLE_SBOX[idx2 as usize],
    ]
}

/// Inverse identity transformation using HURDLE inverse S-box.
#[inline]
#[must_use]
fn transform_identity_inverse(input: &[u8; 3]) -> [u8; 3] {
    let x = HURDLE_INV_SBOX[input[0] as usize];
    let y = HURDLE_INV_SBOX[input[1] as usize];
    let z = HURDLE_INV_SBOX[input[2] as usize];

    [
        (114u8)
            .wrapping_mul(x)
            .wrapping_add((114u8).wrapping_mul(y))
            .wrapping_sub((57u8).wrapping_mul(z)),
        (114u8)
            .wrapping_mul(x)
            .wrapping_sub((57u8).wrapping_mul(y))
            .wrapping_add((114u8).wrapping_mul(z)),
        (57u8)
            .wrapping_neg()
            .wrapping_mul(x)
            .wrapping_add((114u8).wrapping_mul(y))
            .wrapping_add((114u8).wrapping_mul(z)),
    ]
}

// ============================================================================
// TA Primitives (Authentication and Key Derivation)
// ============================================================================

/// TA11: Derives session key KS from key K and random seed RS.
///
/// # Arguments
/// * `key_k` - 128-bit authentication key K
/// * `rs` - 80-bit random seed RS
///
/// # Returns
/// 128-bit session key KS
#[must_use]
pub fn ta11(key_k: &[u8; 16], rs: &[u8; 10]) -> [u8; 16] {
    let mut key_ks = transform_80_to_128_alt(rs);
    hurdle::encrypt_cbc(&mut key_ks, key_k);
    key_ks
}

/// TA12/TA22: Derives response RES and derived cipher key DCK from session key KS and random RAND.
///
/// # Arguments
/// * `key_ks` - 128-bit session key KS
/// * `rand1` - 80-bit random value RAND1
///
/// # Returns
/// Tuple of (RES: 32-bit response, DCK: 10 bytes)
#[must_use]
pub fn ta12(ks: &[u8; 16], rand1: &[u8; 10]) -> (u32, [u8; 10]) {
    let mut ciphertext = transform_80_to_128_alt(rand1);
    hurdle::encrypt_cbc(&mut ciphertext, ks);

    let res = u32::from_be_bytes([
        ciphertext[0] ^ ciphertext[3],
        ciphertext[6],
        ciphertext[9],
        ciphertext[12] ^ ciphertext[15],
    ]);

    let dck = [
        ciphertext[1],
        ciphertext[2],
        ciphertext[4],
        ciphertext[5],
        ciphertext[7],
        ciphertext[8],
        ciphertext[10],
        ciphertext[11],
        ciphertext[13],
        ciphertext[14],
    ];

    (res, dck)
}

/// TA21: Derives session key KS' from key K and random seed RS.
///
/// # Arguments
/// * `key_k` - 128-bit authentication key K
/// * `rs` - 80-bit random seed RS
///
/// # Returns
/// 128-bit session key KS'
#[must_use]
pub fn ta21(key_k: &[u8; 16], rs: &[u8; 10]) -> [u8; 16] {
    // Reverse the challenge
    let mut reversed = [0u8; 10];
    for i in 0..10 {
        reversed[i] = rs[9 - i];
    }

    let mut ksp = transform_80_to_128_alt(&reversed);
    hurdle::encrypt_cbc(&mut ksp, key_k);

    ksp
}

/// TA22: Derives response RES and derived cipher key DCK from session key KS and random RAND.
/// Behaves identically to TA12
///
/// # Arguments
/// * `ksp` - 128-bit session key KS'
/// * `rand2` - 80-bit random value RAND2
///
/// # Returns
/// Tuple of (RES: 32-bit response, DCK: 10 bytes)
#[must_use]
pub fn ta22(ksp: &[u8; 16], rand2: &[u8; 10]) -> (u32, [u8; 10]) {
    ta12(ksp, rand2)
}

/// TA31: Seals a CCK (Common Cipher Key).
///
/// # Arguments
/// * `unsealed_cck` - 80-bit unsealed CCK
/// * `cck_id` - 16-bit CCK identifier
/// * `dck` - 80-bit derived cipher key
///
/// # Returns
/// 120-bit (15 bytes) sealed CCK
#[must_use]
pub fn ta31(unsealed_cck: &[u8; 10], cck_id: u16, dck: &[u8; 10]) -> [u8; 15] {
    let mut sealed = [0u8; 16];
    sealed[0..15].copy_from_slice(&transform_80_to_120_alt(unsealed_cck));

    let sealing_key = cck_sealing_key(cck_id, dck);
    hurdle::encrypt_cbc(&mut sealed, &sealing_key);

    // Ciphertext stealing
    let mut output = [0u8; 15];
    output[0..7].copy_from_slice(&sealed[0..7]);
    output[7..15].copy_from_slice(&sealed[8..16]);
    output
}

/// Derives the HURDLE key that TA31/TA32 use, by folding the CCK ID into the DCK.
fn cck_sealing_key(cck_id: u16, dck: &[u8; 10]) -> [u8; 16] {
    let cck_id = cck_id.to_be_bytes();
    let mut adjusted_dck = [0u8; 10];
    for i in 0..10 {
        adjusted_dck[i] = dck[i] ^ cck_id[i & 1];
    }

    transform_80_to_128(&adjusted_dck)
}

/// TA32: Unseals a CCK (Common Cipher Key).
///
/// # Arguments
/// * `sealed_cck` - 120-bit (15 bytes) sealed CCK
/// * `cck_id` - 16-bit CCK identifier
/// * `dck` - 80-bit derived cipher key
///
/// # Errors
/// Returns [`ManipulationError`] if the recovered CCK fails its redundancy check.
pub fn ta32(
    sealed_cck: &[u8; 15],
    cck_id: u16,
    dck: &[u8; 10],
) -> Result<[u8; 10], ManipulationError> {
    match ta32_unsafe(sealed_cck, cck_id, dck) {
        (_, true) => Err(ManipulationError),
        (cck, false) => Ok(cck),
    }
}

/// TA32, returning the recovered CCK even when it fails its redundancy check.
///
/// Prefer [`ta32`]. This form exists for analysis of malformed or intentionally
/// corrupted traffic; a CCK returned with the manipulation flag set must not be
/// used as key material.
///
/// # Arguments
/// * `sealed_cck` - 120-bit (15 bytes) sealed CCK
/// * `cck_id` - 16-bit CCK identifier
/// * `dck` - 80-bit derived cipher key
///
/// # Returns
/// Tuple of (unsealed CCK: 10 bytes, manipulation flag: bool)
#[must_use]
pub fn ta32_unsafe(sealed_cck: &[u8; 15], cck_id: u16, dck: &[u8; 10]) -> ([u8; 10], bool) {
    let sealing_key = cck_sealing_key(cck_id, dck);
    let unsealed_padded = hurdle::decrypt_cts(sealed_cck, &sealing_key);

    let unsealed = transform_120_to_80_alt(&unsealed_padded);

    // Check manipulation flag
    let mf = ((unsealed_padded[0] ^ unsealed_padded[1]) != unsealed_padded[2])
        || ((unsealed_padded[3] ^ unsealed_padded[4]) != unsealed_padded[5])
        || ((unsealed_padded[6] ^ unsealed_padded[7]) != unsealed_padded[8])
        || ((unsealed_padded[9] ^ unsealed_padded[10]) != unsealed_padded[11])
        || ((unsealed_padded[12] ^ unsealed_padded[13]) != unsealed_padded[14]);

    (unsealed, mf)
}

/// TA41: Derives KSO from key K and random seed RSO. Behaves identically to TA11.
///
/// # Arguments
/// * `key_k` - 128-bit authentication key K
/// * `rso` - 80-bit random seed RSO
///
/// # Returns
/// 128-bit session key KS
#[must_use]
pub fn ta41(key_k: &[u8; 16], rso: &[u8; 10]) -> [u8; 16] {
    ta11(key_k, rso)
}

/// TA51: Seals a key with version number.
///
/// # Arguments
/// * `unsealed` - 80-bit unsealed key
/// * `vn` - 16-bit version number
/// * `key` - 128-bit sealing key
/// * `key_n` - 5-bit key number (must have upper 3 bits clear)
///
/// # Returns
/// 120-bit (15 bytes) sealed key
///
/// # Panics
/// Panics if `key_n` has any of its upper 3 bits set.
#[must_use]
pub fn ta51(unsealed: &[u8; 10], vn: u16, key: &[u8; 16], key_n: u8) -> [u8; 15] {
    assert!(key_n & 0xe0 == 0, "key_n must have upper 3 bits clear");

    let mut unsealed_11 = [0u8; 11];
    unsealed_11[0..10].copy_from_slice(unsealed);
    unsealed_11[10] = key_n;

    let mut sealed = [0u8; 16];
    sealed[0..15].copy_from_slice(&transform_88_to_120(&unsealed_11));

    let adjusted_key = version_adjusted_key(key, vn);
    hurdle::encrypt_cbc(&mut sealed, &adjusted_key);

    // Ciphertext stealing
    let mut output = [0u8; 15];
    output[0..7].copy_from_slice(&sealed[0..7]);
    output[7..15].copy_from_slice(&sealed[8..16]);
    output
}

/// Folds a 16-bit version number into a 128-bit sealing key.
fn version_adjusted_key(key: &[u8; 16], vn: u16) -> [u8; 16] {
    let vn = vn.to_be_bytes();
    let mut adjusted_key = [0u8; 16];
    for i in 0..16 {
        adjusted_key[i] = key[i] ^ vn[i & 1];
    }
    adjusted_key
}

/// TA52: Unseals a key with version number.
///
/// # Arguments
/// * `sealed` - 120-bit (15 bytes) sealed key
/// * `key` - 128-bit sealing key
/// * `vn` - 16-bit version number
///
/// # Returns
/// Tuple of (unsealed key: 10 bytes, key number: u8)
///
/// # Errors
/// Returns [`ManipulationError`] if the recovered key fails its redundancy check.
pub fn ta52(
    sealed: &[u8; 15],
    key: &[u8; 16],
    vn: u16,
) -> Result<([u8; 10], u8), ManipulationError> {
    match ta52_unsafe(sealed, key, vn) {
        (_, true, _) => Err(ManipulationError),
        (unsealed, false, key_n) => Ok((unsealed, key_n)),
    }
}

/// TA52, returning the recovered key even when it fails its redundancy check.
///
/// Prefer [`ta52`]. This form exists for analysis of malformed or intentionally
/// corrupted traffic; a key returned with the manipulation flag set must not be
/// used as key material.
///
/// # Arguments
/// * `sealed` - 120-bit (15 bytes) sealed key
/// * `key` - 128-bit sealing key
/// * `vn` - 16-bit version number
///
/// # Returns
/// Tuple of (unsealed key: 10 bytes, manipulation flag: bool, key_n: u8)
#[must_use]
pub fn ta52_unsafe(sealed: &[u8; 15], key: &[u8; 16], vn: u16) -> ([u8; 10], bool, u8) {
    let adjusted_key = version_adjusted_key(key, vn);
    let unsealed_padded = hurdle::decrypt_cts(sealed, &adjusted_key);

    let unsealed_11 = transform_120_to_88(&unsealed_padded);

    let mut unsealed = [0u8; 10];
    unsealed.copy_from_slice(&unsealed_11[0..10]);
    let key_n = unsealed_11[10];

    // Check manipulation flag
    let mf = ((unsealed_padded[0] ^ unsealed_padded[1]) != unsealed_padded[2])
        || ((unsealed_padded[3] ^ unsealed_padded[4] ^ unsealed_padded[5]) != unsealed_padded[6])
        || ((unsealed_padded[7] ^ unsealed_padded[8] ^ unsealed_padded[9]) != unsealed_padded[10])
        || ((unsealed_padded[11] ^ unsealed_padded[12] ^ unsealed_padded[13])
            != unsealed_padded[14])
        || (key_n & 0xe0 != 0);

    (unsealed, mf, key_n)
}

/// TA61: Computes intermediate key C from authentication key K.
fn ta61_compute_c(key: &[u8; 10]) -> [u8; 8] {
    let key_expanded = transform_80_to_128(key);
    let ctx = HurdleCtx::new(&key_expanded);

    let plaintext = [
        key[0] ^ key[2],
        key[1] ^ key[3],
        key[2] ^ key[4],
        key[3] ^ key[5],
        key[4] ^ key[6],
        key[5] ^ key[7],
        key[6] ^ key[8],
        key[7] ^ key[9],
    ];

    hurdle::encrypt_block(&plaintext, &ctx)
}

/// TA61 inner function: encrypts identity with intermediate key.
fn ta61_inner(intermediate_key: &[u8; 8], identity: &[u8; 3]) -> [u8; 3] {
    let mut id = *identity;

    id[0] ^= intermediate_key[0];
    id[1] ^= intermediate_key[3];
    id[2] ^= intermediate_key[6];

    id = transform_identity(&id);

    id[0] ^= intermediate_key[1];
    id[1] ^= intermediate_key[4];
    id[2] ^= intermediate_key[7];

    id = transform_identity(&id);

    id[0] ^= intermediate_key[2];
    id[1] ^= intermediate_key[5];
    id[2] ^= intermediate_key[0];

    id
}

/// TA61 inner inverse function: decrypts identity with intermediate key.
fn ta61_inner_inv(intermediate_key: &[u8; 8], identity: &[u8; 3]) -> [u8; 3] {
    let mut id = *identity;

    id[0] ^= intermediate_key[2];
    id[1] ^= intermediate_key[5];
    id[2] ^= intermediate_key[0];

    id = transform_identity_inverse(&id);

    id[0] ^= intermediate_key[1];
    id[1] ^= intermediate_key[4];
    id[2] ^= intermediate_key[7];

    id = transform_identity_inverse(&id);

    id[0] ^= intermediate_key[0];
    id[1] ^= intermediate_key[3];
    id[2] ^= intermediate_key[6];

    id
}

/// TA61: Encrypts a 24-bit identity using an 80-bit key.
///
/// # Arguments
/// * `key` - 80-bit authentication key
/// * `identity` - 24-bit identity to encrypt (upper 8 bits ignored)
///
/// # Returns
/// 24-bit encrypted identity (upper 8 bits zero)
#[must_use]
pub fn ta61(key: &[u8; 10], identity: u32) -> u32 {
    let [_, b0, b1, b2] = identity.to_be_bytes();
    let intermediate_key = ta61_compute_c(key);
    let out = ta61_inner(&intermediate_key, &[b0, b1, b2]);
    u32::from_be_bytes([0, out[0], out[1], out[2]])
}

/// TA61 inverse: Decrypts a 24-bit identity using an 80-bit key.
///
/// # Arguments
/// * `key` - 80-bit authentication key
/// * `encrypted_identity` - 24-bit encrypted identity (upper 8 bits ignored)
///
/// # Returns
/// 24-bit decrypted identity (upper 8 bits zero)
#[must_use]
pub fn ta61_inv(key: &[u8; 10], encrypted_identity: u32) -> u32 {
    let [_, b0, b1, b2] = encrypted_identity.to_be_bytes();
    let intermediate_key = ta61_compute_c(key);
    let out = ta61_inner_inv(&intermediate_key, &[b0, b1, b2]);
    u32::from_be_bytes([0, out[0], out[1], out[2]])
}

/// TA71: Derives MGCK from GCK and CCK.
///
/// # Arguments
/// * `gck` - 80-bit group cipher key
/// * `cck` - 80-bit common cipher key
///
/// # Returns
/// 80-bit modified group cipher key
#[must_use]
pub fn ta71(gck: &[u8; 10], cck: &[u8; 10]) -> [u8; 10] {
    let mut plaintext = [0u8; 10];
    for i in 0..10 {
        plaintext[i] = gck[i] ^ cck[i];
    }

    let mut ciphertext = transform_80_to_128_alt(&plaintext);

    let hurdle_key = [
        gck[0],
        gck[1],
        gck[2],
        gck[3],
        gck[4],
        gck[5],
        gck[6] ^ cck[0],
        gck[7] ^ cck[1],
        gck[8] ^ cck[2],
        gck[9] ^ cck[3],
        cck[4],
        cck[5],
        cck[6],
        cck[7],
        cck[8],
        cck[9],
    ];

    hurdle::encrypt_cbc(&mut ciphertext, &hurdle_key);

    let mut mgck = [0u8; 10];
    mgck.copy_from_slice(&ciphertext[3..13]);
    mgck
}

/// TA81: Seals a GCK (Group Cipher Key).
///
/// # Arguments
/// * `unsealed_gck` - 80-bit unsealed GCK
/// * `gck_vn` - 16-bit GCK version number
/// * `gck_n` - 16-bit GCK number
/// * `key` - 128-bit sealing key
///
/// # Returns
/// 120-bit (15 bytes) sealed GCK
#[must_use]
pub fn ta81(unsealed_gck: &[u8; 10], gck_vn: u16, gck_n: u16, key: &[u8; 16]) -> [u8; 15] {
    let gck_n = gck_n.to_be_bytes();

    let mut sealed = [0u8; 16];
    sealed[0] = unsealed_gck[0];
    sealed[1] = unsealed_gck[1];
    sealed[2] = unsealed_gck[2];
    sealed[3] = unsealed_gck[3];
    sealed[4] = sealed[0] ^ sealed[1] ^ sealed[2] ^ sealed[3];
    sealed[5] = unsealed_gck[4];
    sealed[6] = unsealed_gck[5];
    sealed[7] = unsealed_gck[6];
    sealed[8] = unsealed_gck[7];
    sealed[9] = sealed[5] ^ sealed[6] ^ sealed[7] ^ sealed[8];
    sealed[10] = unsealed_gck[8];
    sealed[11] = unsealed_gck[9];
    sealed[12] = gck_n[0];
    sealed[13] = gck_n[1];
    sealed[14] = sealed[10] ^ sealed[11] ^ sealed[12] ^ sealed[13];
    sealed[15] = 0;

    let adjusted_key = version_adjusted_key(key, gck_vn);
    hurdle::encrypt_cbc(&mut sealed, &adjusted_key);

    // Ciphertext stealing
    let mut output = [0u8; 15];
    output[0..7].copy_from_slice(&sealed[0..7]);
    output[7..15].copy_from_slice(&sealed[8..16]);
    output
}

/// TA82: Unseals a GCK (Group Cipher Key).
///
/// # Arguments
/// * `sealed_gck` - 120-bit (15 bytes) sealed GCK
/// * `gck_vn` - 16-bit GCK version number
/// * `key` - 128-bit sealing key
///
/// # Returns
/// Tuple of (unsealed GCK: 10 bytes, gck_n: 16-bit GCK number)
///
/// # Errors
/// Returns [`ManipulationError`] if the recovered GCK fails its redundancy check.
pub fn ta82(
    sealed_gck: &[u8; 15],
    gck_vn: u16,
    key: &[u8; 16],
) -> Result<([u8; 10], u16), ManipulationError> {
    match ta82_unsafe(sealed_gck, gck_vn, key) {
        (_, true, _) => Err(ManipulationError),
        (gck, false, gck_n) => Ok((gck, gck_n)),
    }
}

/// TA82, returning the recovered GCK even when it fails its redundancy check.
///
/// Prefer [`ta82`]. This form exists for analysis of malformed or intentionally
/// corrupted traffic; a GCK returned with the manipulation flag set must not be
/// used as key material.
///
/// # Arguments
/// * `sealed_gck` - 120-bit (15 bytes) sealed GCK
/// * `gck_vn` - 16-bit GCK version number
/// * `key` - 128-bit sealing key
///
/// # Returns
/// Tuple of (unsealed GCK: 10 bytes, manipulation flag: bool, gck_n: 16-bit GCK number)
#[must_use]
pub fn ta82_unsafe(sealed_gck: &[u8; 15], gck_vn: u16, key: &[u8; 16]) -> ([u8; 10], bool, u16) {
    let adjusted_key = version_adjusted_key(key, gck_vn);
    let unsealed_padded = hurdle::decrypt_cts(sealed_gck, &adjusted_key);

    let unsealed_gck = [
        unsealed_padded[0],
        unsealed_padded[1],
        unsealed_padded[2],
        unsealed_padded[3],
        unsealed_padded[5],
        unsealed_padded[6],
        unsealed_padded[7],
        unsealed_padded[8],
        unsealed_padded[10],
        unsealed_padded[11],
    ];

    let gck_n = u16::from_be_bytes([unsealed_padded[12], unsealed_padded[13]]);

    // Check manipulation flag
    let mf = (unsealed_padded[14]
        != (unsealed_padded[10] ^ unsealed_padded[11] ^ unsealed_padded[12] ^ unsealed_padded[13]))
        || (unsealed_padded[9]
            != (unsealed_padded[5] ^ unsealed_padded[6] ^ unsealed_padded[7] ^ unsealed_padded[8]))
        || (unsealed_padded[4]
            != (unsealed_padded[0] ^ unsealed_padded[1] ^ unsealed_padded[2] ^ unsealed_padded[3]));

    (unsealed_gck, mf, gck_n)
}

/// TA91: Seals a GSKO (Group Session Key for OTAR).
///
/// This is a wrapper around TA81 using the last 2 bytes of the unsealed GSKO as the key number.
///
/// # Arguments
/// * `unsealed_gsko` - 96-bit (12 bytes) unsealed GSKO
/// * `gsko_vn` - 16-bit GSKO version number
/// * `key` - 128-bit sealing key
///
/// # Returns
/// 120-bit (15 bytes) sealed GSKO
#[must_use]
pub fn ta91(unsealed_gsko: &[u8; 12], gsko_vn: u16, key: &[u8; 16]) -> [u8; 15] {
    let mut unsealed_gck = [0u8; 10];
    unsealed_gck.copy_from_slice(&unsealed_gsko[0..10]);
    let gck_n = u16::from_be_bytes([unsealed_gsko[10], unsealed_gsko[11]]);
    ta81(&unsealed_gck, gsko_vn, gck_n, key)
}

/// TA92: Unseals a GSKO (Group Session Key for OTAR).
///
/// This is a wrapper around TA82.
///
/// # Arguments
/// * `sealed_gsko` - 120-bit (15 bytes) sealed GSKO
/// * `gsko_vn` - 16-bit GSKO version number
/// * `key` - 128-bit sealing key
///
/// # Errors
/// Returns [`ManipulationError`] if the recovered GSKO fails its redundancy check.
pub fn ta92(
    sealed_gsko: &[u8; 15],
    gsko_vn: u16,
    key: &[u8; 16],
) -> Result<[u8; 12], ManipulationError> {
    match ta92_unsafe(sealed_gsko, gsko_vn, key) {
        (_, true) => Err(ManipulationError),
        (gsko, false) => Ok(gsko),
    }
}

/// TA92, returning the recovered GSKO even when it fails its redundancy check.
///
/// Prefer [`ta92`]. This form exists for analysis of malformed or intentionally
/// corrupted traffic; a GSKO returned with the manipulation flag set must not be
/// used as key material.
///
/// # Arguments
/// * `sealed_gsko` - 120-bit (15 bytes) sealed GSKO
/// * `gsko_vn` - 16-bit GSKO version number
/// * `key` - 128-bit sealing key
///
/// # Returns
/// Tuple of (unsealed GSKO: 12 bytes, manipulation flag: bool)
#[must_use]
pub fn ta92_unsafe(sealed_gsko: &[u8; 15], gsko_vn: u16, key: &[u8; 16]) -> ([u8; 12], bool) {
    let (unsealed_gck, mf, gck_n) = ta82_unsafe(sealed_gsko, gsko_vn, key);
    let gck_n = gck_n.to_be_bytes();

    let mut unsealed_gsko = [0u8; 12];
    unsealed_gsko[0..10].copy_from_slice(&unsealed_gck);
    unsealed_gsko[10] = gck_n[0];
    unsealed_gsko[11] = gck_n[1];

    (unsealed_gsko, mf)
}

// ============================================================================
// TB Primitives (Non-cryptographic)
// ============================================================================

/// TB4: XORs two DCKs together.
///
/// # Arguments
/// * `dck1` - First 80-bit DCK
/// * `dck2` - Second 80-bit DCK
///
/// # Returns
/// 80-bit result DCK
#[must_use]
pub fn tb4(dck1: &[u8; 10], dck2: &[u8; 10]) -> [u8; 10] {
    let mut result = [0u8; 10];
    for i in 0..10 {
        result[i] = dck1[i] ^ dck2[i];
    }
    result
}

/// TB5: Derives ECK from CK, carrier number, location area, and color code.
///
/// # Arguments
/// * `cn` - 12-bit carrier number
/// * `la` - 14-bit location area code
/// * `cc` - 6-bit color code
/// * `ck` - 80-bit cipher key
///
/// # Returns
/// 80-bit effective cipher key
///
/// # Panics
/// Panics if `cn` is not 12 bits, `la` is not 14 bits, or `cc` is not 6 bits.
#[must_use]
pub fn tb5(cn: u16, la: u16, cc: u8, ck: &[u8; 10]) -> [u8; 10] {
    let w_cn = cn;
    let w_la = la;

    assert!(w_cn & !0xFFF == 0, "cn must be 12 bits");
    assert!(w_la & !0x3FFF == 0, "la must be 14 bits");
    assert!(cc & !0x3F == 0, "cc must be 6 bits");

    // Build mask: [ la:14 cn:12 cc:6 cn:12 cc:6 cn:12 cc:6 cn:12 ]
    let mask0: u16 = ((w_la as u32) << 2 | (w_cn as u32) >> 10) as u16;
    let mask1: u32 =
        ((w_cn as u32) << 22) | ((cc as u32) << 16) | ((w_cn as u32) << 4) | ((cc as u32) >> 2);
    let mask2: u32 =
        ((cc as u32) << 30) | ((w_cn as u32) << 18) | ((cc as u32) << 12) | (w_cn as u32);

    let input0 = u16::from_be_bytes([ck[0], ck[1]]);
    let input1 = u32::from_be_bytes([ck[2], ck[3], ck[4], ck[5]]);
    let input2 = u32::from_be_bytes([ck[6], ck[7], ck[8], ck[9]]);

    let out0 = (input0 ^ mask0).to_be_bytes();
    let out1 = (input1 ^ mask1).to_be_bytes();
    let out2 = (input2 ^ mask2).to_be_bytes();

    [
        out0[0], out0[1], out1[0], out1[1], out1[2], out1[3], out2[0], out2[1], out2[2], out2[3],
    ]
}

/// TB6: Derives ECK from SCK, carrier number, and SSI.
///
/// # Arguments
/// * `sck` - 80-bit static cipher key
/// * `cn` - 12-bit carrier number
/// * `ssi` - 24-bit short subscriber identity (upper 8 bits ignored)
///
/// # Returns
/// 80-bit effective cipher key
#[must_use]
pub fn tb6(sck: &[u8; 10], cn: u16, ssi: u32) -> [u8; 10] {
    let w_cn = cn;
    let dw_ssi = ssi & 0x00FF_FFFF;

    // Build mask: [ cn:12 ssi:24 cn:12 ssi:24 lsb(ssi):8 ]
    let mask0: u16 = (((w_cn as u32) << 4) | (dw_ssi >> 20)) as u16;
    let mask1: u32 = (dw_ssi << 12) | (w_cn as u32);
    let mask2: u32 = (dw_ssi << 8) | (dw_ssi & 0xff);

    let input0 = u16::from_be_bytes([sck[0], sck[1]]);
    let input1 = u32::from_be_bytes([sck[2], sck[3], sck[4], sck[5]]);
    let input2 = u32::from_be_bytes([sck[6], sck[7], sck[8], sck[9]]);

    let out0 = (input0 ^ mask0).to_be_bytes();
    let out1 = (input1 ^ mask1).to_be_bytes();
    let out2 = (input2 ^ mask2).to_be_bytes();

    [
        out0[0], out0[1], out1[0], out1[1], out1[2], out1[3], out2[0], out2[1], out2[2], out2[3],
    ]
}

/// TB7: Expands a 96-bit GSKO to 128 bits.
///
/// # Arguments
/// * `gsko` - 96-bit (12 bytes) group session key for OTAR
///
/// # Returns
/// 128-bit (16 bytes) expanded GSKO
#[must_use]
pub fn tb7(gsko: &[u8; 12]) -> [u8; 16] {
    [
        gsko[0],
        gsko[1],
        gsko[2],
        gsko[0] ^ gsko[1] ^ gsko[2],
        gsko[3],
        gsko[4],
        gsko[5],
        gsko[3] ^ gsko[4] ^ gsko[5],
        gsko[6],
        gsko[7],
        gsko[8],
        gsko[6] ^ gsko[7] ^ gsko[8],
        gsko[9],
        gsko[10],
        gsko[11],
        gsko[9] ^ gsko[10] ^ gsko[11],
    ]
}

#[cfg(test)]
mod tests {
    // Vector tables are naturally wide tuples of fixed-size arrays.
    #![allow(clippy::type_complexity)]

    use super::*;

    // All vectors in this module are taken from tests.c in
    // https://github.com/MidnightBlueLabs/TETRA_crypto, the reference C
    // implementation.

    // ------------------------------------------------------------------
    // Transformations
    // ------------------------------------------------------------------

    #[test]
    fn vectors_transform_80_to_120_alt() {
        const VECTORS: &[([u8; 10], [u8; 15])] = &[
            (
                [0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD],
                [
                    0x45, 0x67, 0x22, 0x89, 0xAB, 0x22, 0xCD, 0xEF, 0x22, 0xAA, 0xBB, 0x11, 0xCC,
                    0xDD, 0x11,
                ],
            ),
            (
                [0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA],
                [
                    0xE8, 0xD4, 0x3C, 0x7C, 0xA2, 0xDE, 0xED, 0xAE, 0x43, 0x0C, 0xFB, 0xF7, 0xF0,
                    0xBA, 0x4A,
                ],
            ),
            (
                [0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0xE2, 0x29],
                [
                    0xC5, 0x61, 0xA4, 0x75, 0xBF, 0xCA, 0xBE, 0x35, 0x8B, 0x68, 0x91, 0xF9, 0xE2,
                    0x29, 0xCB,
                ],
            ),
            (
                [0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x2E, 0xC8],
                [
                    0x06, 0x96, 0x90, 0xE8, 0x3D, 0xD5, 0x16, 0x60, 0x76, 0x89, 0x89, 0x00, 0x2E,
                    0xC8, 0xE6,
                ],
            ),
            (
                [0x4A, 0x1E, 0x24, 0x93, 0x04, 0xEF, 0xC2, 0xF9, 0x5C, 0xBC],
                [
                    0x4A, 0x1E, 0x54, 0x24, 0x93, 0xB7, 0x04, 0xEF, 0xEB, 0xC2, 0xF9, 0x3B, 0x5C,
                    0xBC, 0xE0,
                ],
            ),
            (
                [0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E],
                [
                    0xFF, 0xDB, 0x24, 0xFB, 0xCD, 0x36, 0x89, 0x0C, 0x85, 0xF7, 0x9D, 0x6A, 0x22,
                    0x4E, 0x6C,
                ],
            ),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_80_to_120_alt(input), *expected);
        }
    }

    #[test]
    fn vectors_transform_88_to_120() {
        const VECTORS: &[([u8; 11], [u8; 15])] = &[
            (
                [
                    0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD,
                ],
                [
                    0x23, 0x45, 0x66, 0x67, 0x89, 0xAB, 0x45, 0xCD, 0xEF, 0xAA, 0x88, 0xBB, 0xCC,
                    0xDD, 0xAA,
                ],
            ),
            (
                [
                    0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA,
                ],
                [
                    0xF8, 0xE8, 0x10, 0xD4, 0x7C, 0xA2, 0x0A, 0xED, 0xAE, 0x0C, 0x4F, 0xFB, 0xF0,
                    0xBA, 0xB1,
                ],
            ),
            (
                [
                    0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0xE2, 0x29,
                ],
                [
                    0x41, 0xC5, 0x84, 0x61, 0x75, 0xBF, 0xAB, 0xBE, 0x35, 0x68, 0xE3, 0x91, 0xE2,
                    0x29, 0x5A,
                ],
            ),
            (
                [
                    0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x2E, 0xC8,
                ],
                [
                    0x3E, 0x06, 0x38, 0x96, 0xE8, 0x3D, 0x43, 0x16, 0x60, 0x89, 0xFF, 0x89, 0x2E,
                    0xC8, 0x6F,
                ],
            ),
            (
                [
                    0x38, 0x4A, 0x1E, 0x24, 0x93, 0x04, 0xEF, 0xC2, 0xF9, 0x5C, 0xBC,
                ],
                [
                    0x38, 0x4A, 0x72, 0x1E, 0x24, 0x93, 0xA9, 0x04, 0xEF, 0xC2, 0x29, 0xF9, 0x5C,
                    0xBC, 0x19,
                ],
            ),
            (
                [
                    0x87, 0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E,
                ],
                [
                    0x87, 0xFF, 0x78, 0xDB, 0xFB, 0xCD, 0xED, 0x89, 0x0C, 0xF7, 0x72, 0x9D, 0x22,
                    0x4E, 0xF1,
                ],
            ),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_88_to_120(input), *expected);
        }
    }

    #[test]
    fn vectors_transform_80_to_128() {
        const VECTORS: &[([u8; 10], [u8; 16])] = &[
            (
                [0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD],
                [
                    0xBC, 0x22, 0x45, 0xDD, 0x33, 0x67, 0xCC, 0x44, 0x89, 0xBB, 0x55, 0xAB, 0xAA,
                    0xBC, 0xCD, 0xEF,
                ],
            ),
            (
                [0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA],
                [
                    0x24, 0xA2, 0xE8, 0xBA, 0xC4, 0xD4, 0xF0, 0x77, 0x7C, 0xFB, 0xAE, 0xA2, 0x0C,
                    0x9B, 0xED, 0xAE,
                ],
            ),
            (
                [0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0xE2, 0x29],
                [
                    0x7F, 0xEE, 0xC5, 0x29, 0x43, 0x61, 0xE2, 0x06, 0x75, 0x91, 0x27, 0xBF, 0x68,
                    0xF3, 0xBE, 0x35,
                ],
            ),
            (
                [0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x2E, 0xC8],
                [
                    0xCB, 0xCE, 0x06, 0xC8, 0xC4, 0x96, 0x2E, 0x71, 0xE8, 0x89, 0xC6, 0x3D, 0x89,
                    0x76, 0x16, 0x60,
                ],
            ),
            (
                [0x4A, 0x1E, 0x24, 0x93, 0x04, 0xEF, 0xC2, 0xF9, 0x5C, 0xBC],
                [
                    0xC7, 0x06, 0x4A, 0xBC, 0x7A, 0x1E, 0x5C, 0x1D, 0x24, 0xF9, 0x55, 0x93, 0xC2,
                    0xF3, 0x04, 0xEF,
                ],
            ),
            (
                [0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E],
                [
                    0x79, 0x4D, 0xFF, 0x4E, 0xFD, 0xDB, 0x22, 0x98, 0xFB, 0x9D, 0xC4, 0xCD, 0xF7,
                    0x95, 0x89, 0x0C,
                ],
            ),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_80_to_128(input), *expected);
        }
    }

    #[test]
    fn vectors_transform_80_to_128_alt() {
        const VECTORS: &[([u8; 10], [u8; 16])] = &[
            (
                [0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD],
                [
                    0x45, 0x67, 0x22, 0x89, 0xAB, 0x22, 0xCD, 0xEF, 0x22, 0xAA, 0xBB, 0x11, 0xCC,
                    0xDD, 0x11, 0x88,
                ],
            ),
            (
                [0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA],
                [
                    0xE8, 0xD4, 0x3C, 0x7C, 0xA2, 0xDE, 0xED, 0xAE, 0x43, 0x0C, 0xFB, 0xF7, 0xF0,
                    0xBA, 0x4A, 0x9E,
                ],
            ),
            (
                [0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0xE2, 0x29],
                [
                    0xC5, 0x61, 0xA4, 0x75, 0xBF, 0xCA, 0xBE, 0x35, 0x8B, 0x68, 0x91, 0xF9, 0xE2,
                    0x29, 0xCB, 0xBD,
                ],
            ),
            (
                [0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x2E, 0xC8],
                [
                    0x06, 0x96, 0x90, 0xE8, 0x3D, 0xD5, 0x16, 0x60, 0x76, 0x89, 0x89, 0x00, 0x2E,
                    0xC8, 0xE6, 0xC1,
                ],
            ),
            (
                [0x4A, 0x1E, 0x24, 0x93, 0x04, 0xEF, 0xC2, 0xF9, 0x5C, 0xBC],
                [
                    0x4A, 0x1E, 0x54, 0x24, 0x93, 0xB7, 0x04, 0xEF, 0xEB, 0xC2, 0xF9, 0x3B, 0x5C,
                    0xBC, 0xE0, 0x11,
                ],
            ),
            (
                [0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E],
                [
                    0xFF, 0xDB, 0x24, 0xFB, 0xCD, 0x36, 0x89, 0x0C, 0x85, 0xF7, 0x9D, 0x6A, 0x22,
                    0x4E, 0x6C, 0xB5,
                ],
            ),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_80_to_128_alt(input), *expected);
        }
    }

    #[test]
    fn vectors_transform_120_to_88() {
        const VECTORS: &[([u8; 15], [u8; 11])] = &[
            (
                [
                    0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD, 0xBC, 0x22,
                    0x45, 0xDD,
                ],
                [
                    0x23, 0x45, 0x89, 0xAB, 0xCD, 0xAA, 0xBB, 0xCC, 0xBC, 0x22, 0x45,
                ],
            ),
            (
                [
                    0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA, 0xE8, 0x3D,
                    0x16, 0x60,
                ],
                [
                    0xF8, 0xE8, 0x7C, 0xA2, 0xED, 0x0C, 0xFB, 0xF0, 0xE8, 0x3D, 0x16,
                ],
            ),
            (
                [
                    0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0xE2, 0x29, 0xF7, 0x9D,
                    0x22, 0x4E,
                ],
                [
                    0x41, 0xC5, 0x75, 0xBF, 0xBE, 0x68, 0x91, 0xE2, 0xF7, 0x9D, 0x22,
                ],
            ),
            (
                [
                    0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x2E, 0xC8, 0x57, 0x87,
                    0xFF, 0xDB,
                ],
                [
                    0x3E, 0x06, 0xE8, 0x3D, 0x16, 0x89, 0x89, 0x2E, 0x57, 0x87, 0xFF,
                ],
            ),
            (
                [
                    0x38, 0x4A, 0x1E, 0x24, 0x93, 0x04, 0xEF, 0xC2, 0xF9, 0x5C, 0xBC, 0x89, 0xAB,
                    0xCD, 0xEF,
                ],
                [
                    0x38, 0x4A, 0x24, 0x93, 0x04, 0xC2, 0xF9, 0x5C, 0x89, 0xAB, 0xCD,
                ],
            ),
            (
                [
                    0x87, 0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E, 0x0C, 0xFB,
                    0xF0, 0xBA,
                ],
                [
                    0x87, 0xFF, 0xFB, 0xCD, 0x89, 0xF7, 0x9D, 0x22, 0x0C, 0xFB, 0xF0,
                ],
            ),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_120_to_88(input), *expected);
        }
    }

    #[test]
    fn vectors_transform_identity() {
        const VECTORS: &[([u8; 3], [u8; 3])] = &[
            ([0xE7, 0x00, 0xEE], [0xF0, 0x3B, 0xD3]),
            ([0x2E, 0x22, 0x00], [0xC6, 0x22, 0x3E]),
            ([0xBB, 0x68, 0x9D], [0x0D, 0x1E, 0x16]),
            ([0xFB, 0x13, 0x4D], [0x85, 0xFE, 0xA3]),
        ];

        for (input, expected) in VECTORS {
            assert_eq!(transform_identity(input), *expected);
            assert_eq!(transform_identity_inverse(expected), *input);
        }
    }

    #[test]
    fn transform_120_to_80_alt_inverts_80_to_120_alt() {
        const INPUTS: &[[u8; 10]] = &[
            [0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0xCC, 0xDD],
            [0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0xF0, 0xBA],
            [0xFF, 0xDB, 0xFB, 0xCD, 0x89, 0x0C, 0xF7, 0x9D, 0x22, 0x4E],
        ];

        for input in INPUTS {
            assert_eq!(
                transform_120_to_80_alt(&transform_80_to_120_alt(input)),
                *input
            );
        }
    }

    // ------------------------------------------------------------------
    // TB primitives
    // ------------------------------------------------------------------

    #[test]
    fn vectors_tb4() {
        const VECTORS: &[([u8; 10], [u8; 10], [u8; 10])] = &[
            (
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB],
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB],
                [0x00; 10],
            ),
            (
                [0xBD, 0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB],
                [0x56, 0x3B, 0x92, 0xC2, 0xA2, 0x27, 0x5A, 0x0F, 0x61, 0x13],
                [0xEB, 0xC3, 0x7A, 0x16, 0xDE, 0x85, 0xB7, 0xA1, 0x6D, 0xE8],
            ),
            (
                [0x8A, 0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91],
                [0x2D, 0xCA, 0xB8, 0x83, 0xAA, 0xC7, 0x09, 0xEB, 0x45, 0x66],
                [0xA7, 0x8B, 0x7D, 0xE2, 0xDF, 0x78, 0xB7, 0xDE, 0x2D, 0xF7],
            ),
            (
                [0xBA, 0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89],
                [0x9A, 0x87, 0xD3, 0x69, 0x9D, 0x42, 0xCB, 0x3F, 0x7E, 0xDE],
                [0x20, 0xB9, 0xD5, 0xFF, 0x75, 0x7F, 0xDD, 0x5F, 0xF7, 0x57],
            ),
        ];

        for (dck1, dck2, expected) in VECTORS {
            assert_eq!(tb4(dck1, dck2), *expected);
        }
    }

    #[test]
    fn vectors_tb5() {
        const VECTORS: &[(u16, u16, u8, [u8; 10], [u8; 10])] = &[
            (
                0x02BC,
                0x1DCC,
                0x05,
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB],
                [0x76, 0x13, 0xEA, 0x62, 0xA2, 0x6A, 0x87, 0x1F, 0xF8, 0x07],
            ),
            (
                0x0DE8,
                0x3AF0,
                0x16,
                [0xBD, 0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB],
                [0x56, 0x3B, 0x92, 0xC2, 0xA2, 0x27, 0x5A, 0x0F, 0x61, 0x13],
            ),
            (
                0x0DF7,
                0x29E2,
                0x22,
                [0x8A, 0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91],
                [0x2D, 0xCA, 0xB8, 0x83, 0xAA, 0xC7, 0x09, 0xEB, 0x45, 0x66],
            ),
            (
                0x0757,
                0x082E,
                0x3F,
                [0xBA, 0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89],
                [0x9A, 0x87, 0xD3, 0x69, 0x9D, 0x42, 0xCB, 0x3F, 0x7E, 0xDE],
            ),
        ];

        for (cn, la, cc, ck, expected) in VECTORS {
            assert_eq!(tb5(*cn, *la, *cc, ck), *expected);
        }
    }

    #[test]
    fn vectors_tb6() {
        const VECTORS: &[([u8; 10], u16, u32, [u8; 10])] = &[
            (
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB],
                0x02BC,
                0x1DCC05,
                [0x2A, 0xE2, 0x99, 0xA7, 0xDB, 0x17, 0xD0, 0x23, 0xAF, 0xBE],
            ),
            (
                [0xBD, 0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB],
                0x0DE8,
                0x3AF016,
                [0x63, 0x7B, 0x47, 0xD5, 0x11, 0x4A, 0xD7, 0x5E, 0x1A, 0xED],
            ),
            (
                [0x8A, 0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91],
                0x0DF7,
                0x29E222,
                [0x55, 0x33, 0x5B, 0x43, 0x58, 0x48, 0x97, 0xD7, 0x4A, 0xB3],
            ),
            (
                [0xBA, 0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89],
                0x0757,
                0x082E3F,
                [0xCF, 0x4E, 0x84, 0x75, 0x1F, 0x6A, 0x1E, 0x4E, 0xB6, 0xB6],
            ),
        ];

        for (sck, cn, ssi, expected) in VECTORS {
            assert_eq!(tb6(sck, *cn, *ssi), *expected);
        }
    }

    #[test]
    fn vectors_tb7() {
        const VECTORS: &[([u8; 12], [u8; 16])] = &[
            (
                [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB, 0x02, 0xBC,
                ],
                [
                    0x01, 0x23, 0x45, 0x67, 0x67, 0x89, 0xAB, 0x45, 0xCD, 0xEF, 0xAA, 0x88, 0xBB,
                    0x02, 0xBC, 0x05,
                ],
            ),
            (
                [
                    0xBD, 0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB, 0x0D, 0xE8,
                ],
                [
                    0xBD, 0xF8, 0xE8, 0xAD, 0xD4, 0x7C, 0xA2, 0x0A, 0xED, 0xAE, 0x0C, 0x4F, 0xFB,
                    0x0D, 0xE8, 0x1E,
                ],
            ),
            (
                [
                    0x8A, 0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91, 0x0D, 0xF7,
                ],
                [
                    0x8A, 0x41, 0xC5, 0x0E, 0x61, 0x75, 0xBF, 0xAB, 0xBE, 0x35, 0x68, 0xE3, 0x91,
                    0x0D, 0xF7, 0x6B,
                ],
            ),
            (
                [
                    0xBA, 0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89, 0x07, 0x57,
                ],
                [
                    0xBA, 0x3E, 0x06, 0x82, 0x96, 0xE8, 0x3D, 0x43, 0x16, 0x60, 0x89, 0xFF, 0x89,
                    0x07, 0x57, 0xD9,
                ],
            ),
        ];

        for (gsko, expected) in VECTORS {
            assert_eq!(tb7(gsko), *expected);
        }
    }

    // ------------------------------------------------------------------
    // TA primitives
    // ------------------------------------------------------------------

    /// (K, RS, expected KS) shared by the ta11/ta41 and ta21 vectors.
    const AUTH_KEYS: &[([u8; 16], [u8; 10])] = &[
        (
            [
                0x77, 0xe7, 0x9f, 0xee, 0x7f, 0xc6, 0x54, 0xdc, 0x65, 0x44, 0x64, 0x4f, 0xdf, 0x47,
                0x68, 0x15,
            ],
            [0x00; 10],
        ),
        (
            [
                0xc6, 0x2e, 0x22, 0x85, 0x03, 0x40, 0xbc, 0xeb, 0x55, 0x52, 0x22, 0x28, 0x60, 0x17,
                0x3d, 0x7e,
            ],
            [0x56, 0x5a, 0x72, 0xd6, 0x3c, 0xce, 0xed, 0x0b, 0x6f, 0x30],
        ),
        (
            [
                0x4e, 0xbb, 0x68, 0x9d, 0x87, 0x4a, 0xd6, 0x41, 0x79, 0x05, 0xc0, 0xed, 0xaa, 0x3f,
                0x90, 0xec,
            ],
            [0x93, 0x5e, 0x49, 0xfc, 0xdc, 0xbb, 0x47, 0x58, 0x19, 0x55],
        ),
        (
            [
                0x67, 0xfb, 0x13, 0x4d, 0xd7, 0x9c, 0x7d, 0x77, 0xf5, 0x2a, 0x5d, 0xce, 0xf2, 0x3d,
                0xe6, 0xfd,
            ],
            [0xb8, 0x24, 0xff, 0xb1, 0x37, 0xa4, 0xef, 0x87, 0xe0, 0x7a],
        ),
    ];

    #[test]
    fn vectors_ta11_ta41() {
        const EXPECTED: &[[u8; 16]] = &[
            [
                0x9C, 0x84, 0x51, 0xA3, 0x56, 0x95, 0xD3, 0x3C, 0x30, 0x94, 0x37, 0x12, 0x02, 0x48,
                0x54, 0x53,
            ],
            [
                0x77, 0xBC, 0x47, 0xF6, 0x5C, 0x87, 0xC1, 0xE7, 0x49, 0xB7, 0x4F, 0xDE, 0xA6, 0xB5,
                0x46, 0x61,
            ],
            [
                0x48, 0x9C, 0x79, 0xEA, 0x05, 0x2F, 0xDE, 0xFA, 0x90, 0x2A, 0x83, 0x3F, 0x26, 0xCF,
                0x12, 0x7C,
            ],
            [
                0xB7, 0x14, 0x21, 0xBA, 0x11, 0xCF, 0xD5, 0x4A, 0xD6, 0xC4, 0xD2, 0x57, 0x92, 0x5A,
                0x53, 0xB2,
            ],
        ];

        for ((key_k, rs), expected) in AUTH_KEYS.iter().zip(EXPECTED) {
            assert_eq!(ta11(key_k, rs), *expected);
            assert_eq!(ta41(key_k, rs), *expected);
        }
    }

    #[test]
    fn vectors_ta21() {
        const EXPECTED: &[[u8; 16]] = &[
            [
                0x9C, 0x84, 0x51, 0xA3, 0x56, 0x95, 0xD3, 0x3C, 0x30, 0x94, 0x37, 0x12, 0x02, 0x48,
                0x54, 0x53,
            ],
            [
                0xFC, 0xFA, 0xF4, 0x55, 0x92, 0xDF, 0xC6, 0x5D, 0x8A, 0x1F, 0x5C, 0x45, 0xDC, 0xA2,
                0x93, 0xDA,
            ],
            [
                0x5E, 0x4C, 0x24, 0x1E, 0x21, 0x91, 0x5A, 0x48, 0x07, 0x05, 0x29, 0x42, 0xAF, 0x14,
                0xAC, 0xCD,
            ],
            [
                0xAD, 0x31, 0x0A, 0xEF, 0x61, 0xB0, 0x6B, 0x2A, 0x6C, 0x83, 0x30, 0xC6, 0x14, 0x5B,
                0x7F, 0xEE,
            ],
        ];

        for ((key_k, rs), expected) in AUTH_KEYS.iter().zip(EXPECTED) {
            assert_eq!(ta21(key_k, rs), *expected);
        }
    }

    /// TA12/TA22 has no published vectors; pin it against TA11 so that the RES
    /// and DCK bit selection cannot drift unnoticed.
    #[test]
    fn ta12_selects_res_and_dck_from_the_ciphertext() {
        let (key_k, rs) = &AUTH_KEYS[1];
        let key_ks = ta11(key_k, rs);
        let rand = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB];

        let mut ciphertext = transform_80_to_128_alt(&rand);
        hurdle::encrypt_cbc(&mut ciphertext, &key_ks);

        let (res, dck) = ta12(&key_ks, &rand);

        assert_eq!(
            res,
            u32::from_be_bytes([
                ciphertext[0] ^ ciphertext[3],
                ciphertext[6],
                ciphertext[9],
                ciphertext[12] ^ ciphertext[15],
            ])
        );
        assert_eq!(
            dck,
            [
                ciphertext[1],
                ciphertext[2],
                ciphertext[4],
                ciphertext[5],
                ciphertext[7],
                ciphertext[8],
                ciphertext[10],
                ciphertext[11],
                ciphertext[13],
                ciphertext[14],
            ]
        );
    }

    const CCK_VECTORS: &[([u8; 10], u16, [u8; 10], [u8; 15])] = &[
        (
            [0x00; 10],
            0x6b18,
            [0x5f, 0xb0, 0x44, 0x2f, 0x4b, 0x5e, 0xe2, 0xf0, 0xea, 0x91],
            [
                0xA3, 0x48, 0x85, 0xFC, 0x27, 0x7D, 0x8D, 0x96, 0x11, 0xD4, 0x0E, 0x22, 0x40, 0x0A,
                0x14,
            ],
        ),
        (
            [0x7d, 0x33, 0x96, 0x8e, 0xf5, 0xb5, 0x34, 0x3d, 0x3d, 0x0e],
            0xb2e3,
            [0x08, 0x4a, 0xc4, 0x80, 0x91, 0x56, 0xce, 0x54, 0x4c, 0xb2],
            [
                0xBB, 0xE6, 0xF1, 0xBC, 0x44, 0x85, 0x0B, 0xC7, 0x35, 0x3C, 0xBB, 0xB4, 0xAF, 0x5B,
                0x39,
            ],
        ),
        (
            [0x39, 0xec, 0x0e, 0x26, 0xf2, 0x27, 0xef, 0xf7, 0x64, 0x8f],
            0xa086,
            [0xfd, 0xaf, 0xc2, 0x1c, 0xc8, 0x65, 0xa7, 0xa0, 0x85, 0xec],
            [
                0xBB, 0x07, 0xEB, 0xB6, 0x78, 0x17, 0xA2, 0xC0, 0xEF, 0xA9, 0xE3, 0x3C, 0xBC, 0x7B,
                0x7B,
            ],
        ),
        (
            [0xd6, 0x07, 0x5e, 0x8e, 0x93, 0xd9, 0x50, 0x14, 0xc3, 0x75],
            0x2286,
            [0xfc, 0x4c, 0xa2, 0x29, 0x7f, 0xba, 0xf0, 0x96, 0x2e, 0x5b],
            [
                0x18, 0xE0, 0x90, 0x00, 0x4A, 0xC3, 0xBD, 0x2C, 0xC1, 0x45, 0x3A, 0x33, 0x8F, 0x16,
                0xD3,
            ],
        ),
    ];

    #[test]
    fn vectors_ta31_ta32() {
        for (unsealed, cck_id, dck, sealed) in CCK_VECTORS {
            assert_eq!(ta31(unsealed, *cck_id, dck), *sealed);
            assert_eq!(ta32(sealed, *cck_id, dck), Ok(*unsealed));
            assert_eq!(ta32_unsafe(sealed, *cck_id, dck), (*unsealed, false));
        }
    }

    #[test]
    fn ta32_detects_manipulation() {
        let (_, cck_id, dck, sealed) = &CCK_VECTORS[1];

        for byte in 0..15 {
            let mut corrupted = *sealed;
            corrupted[byte] ^= 0x01;

            assert_eq!(
                ta32(&corrupted, *cck_id, dck),
                Err(ManipulationError),
                "flipping byte {byte} went undetected"
            );
            assert!(ta32_unsafe(&corrupted, *cck_id, dck).1);
        }
    }

    #[test]
    fn ta32_rejects_wrong_dck() {
        let (_, cck_id, dck, sealed) = &CCK_VECTORS[1];
        let mut wrong_dck = *dck;
        wrong_dck[0] ^= 0xff;

        assert_eq!(ta32(sealed, *cck_id, &wrong_dck), Err(ManipulationError));
    }

    const SEALED_KEY_VECTORS: &[([u8; 10], u16, [u8; 16], u8, [u8; 15])] = &[
        (
            [0x00; 10],
            0x0f6d,
            [
                0x77, 0xe7, 0x9f, 0xee, 0x7f, 0xc6, 0x54, 0xdc, 0x65, 0x44, 0x64, 0x4f, 0xdf, 0x47,
                0x68, 0x15,
            ],
            0x0f,
            [
                0x08, 0x3D, 0x05, 0xA7, 0x8E, 0x86, 0xFD, 0x5F, 0x46, 0xD6, 0x2B, 0x28, 0x42, 0x2B,
                0x0B,
            ],
        ),
        (
            [0x56, 0x5a, 0x72, 0xd6, 0x3c, 0xce, 0xed, 0x0b, 0x6f, 0x30],
            0x790a,
            [
                0xc6, 0x2e, 0x22, 0x85, 0x03, 0x40, 0xbc, 0xeb, 0x55, 0x52, 0x22, 0x28, 0x60, 0x17,
                0x3d, 0x7e,
            ],
            0x1b,
            [
                0x90, 0xB1, 0xEF, 0x3A, 0xCE, 0x5C, 0xAD, 0x1A, 0x87, 0x2A, 0x75, 0x39, 0xBC, 0xCA,
                0xA4,
            ],
        ),
        (
            [0x93, 0x5e, 0x49, 0xfc, 0xdc, 0xbb, 0x47, 0x58, 0x19, 0x55],
            0x60ab,
            [
                0x4e, 0xbb, 0x68, 0x9d, 0x87, 0x4a, 0xd6, 0x41, 0x79, 0x05, 0xc0, 0xed, 0xaa, 0x3f,
                0x90, 0xec,
            ],
            0x13,
            [
                0x2D, 0xDA, 0x81, 0xF9, 0x9C, 0xA3, 0x1C, 0x3E, 0xD8, 0xE6, 0xDE, 0x31, 0xF1, 0x6D,
                0x58,
            ],
        ),
        (
            [0xb8, 0x24, 0xff, 0xb1, 0x37, 0xa4, 0xef, 0x87, 0xe0, 0x7a],
            0x4cad,
            [
                0x67, 0xfb, 0x13, 0x4d, 0xd7, 0x9c, 0x7d, 0x77, 0xf5, 0x2a, 0x5d, 0xce, 0xf2, 0x3d,
                0xe6, 0xfd,
            ],
            0x03,
            [
                0x3E, 0x7C, 0x8E, 0x73, 0x3B, 0xC1, 0x33, 0xA7, 0x0D, 0x27, 0x83, 0x97, 0x43, 0x50,
                0x30,
            ],
        ),
    ];

    #[test]
    fn vectors_ta51_ta52() {
        for (unsealed, vn, key, key_n, sealed) in SEALED_KEY_VECTORS {
            assert_eq!(ta51(unsealed, *vn, key, *key_n), *sealed);
            assert_eq!(ta52(sealed, key, *vn), Ok((*unsealed, *key_n)));
            assert_eq!(ta52_unsafe(sealed, key, *vn), (*unsealed, false, *key_n));
        }
    }

    #[test]
    fn ta52_detects_manipulation() {
        let (_, vn, key, _, sealed) = &SEALED_KEY_VECTORS[1];

        for byte in 0..15 {
            let mut corrupted = *sealed;
            corrupted[byte] ^= 0x01;

            assert_eq!(
                ta52(&corrupted, key, *vn),
                Err(ManipulationError),
                "flipping byte {byte} went undetected"
            );
        }
    }

    #[test]
    fn vectors_ta61() {
        const VECTORS: &[([u8; 10], u32, u32)] = &[
            (
                [0xc6, 0x2e, 0x22, 0x85, 0x03, 0x40, 0xbc, 0xeb, 0x55, 0x52],
                0x565A72,
                0xC44853,
            ),
            (
                [0x77, 0xe7, 0x9f, 0xee, 0x7f, 0xc6, 0x54, 0xdc, 0x65, 0x44],
                0x000000,
                0x019887,
            ),
            (
                [0x4e, 0xbb, 0x68, 0x9d, 0x87, 0x4a, 0xd6, 0x41, 0x79, 0x05],
                0x935E49,
                0xEF70E4,
            ),
            (
                [0x67, 0xfb, 0x13, 0x4d, 0xd7, 0x9c, 0x7d, 0x77, 0xf5, 0x2a],
                0xB824FF,
                0xE69AD6,
            ),
        ];

        for (key, identity, encrypted) in VECTORS {
            assert_eq!(ta61(key, *identity), *encrypted);
            assert_eq!(ta61_inv(key, *encrypted), *identity);
        }
    }

    #[test]
    fn vectors_ta71() {
        const VECTORS: &[([u8; 10], [u8; 10], [u8; 10])] = &[
            (
                [0x00; 10],
                [0x00; 10],
                [0x32, 0x14, 0xCD, 0x6B, 0xC0, 0x48, 0x8C, 0xDC, 0x46, 0x76],
            ),
            (
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xAA, 0xBB],
                [0xBD, 0xF8, 0xE8, 0xD4, 0x7C, 0xA2, 0xED, 0xAE, 0x0C, 0xFB],
                [0x90, 0xC6, 0x03, 0x7D, 0x99, 0xDB, 0x19, 0x7C, 0xAF, 0x27],
            ),
            (
                [0x8A, 0x41, 0xC5, 0x61, 0x75, 0xBF, 0xBE, 0x35, 0x68, 0x91],
                [0xBA, 0x3E, 0x06, 0x96, 0xE8, 0x3D, 0x16, 0x60, 0x89, 0x89],
                [0x50, 0x86, 0x5D, 0x57, 0xF9, 0xB3, 0xD6, 0x1B, 0x90, 0x99],
            ),
        ];

        for (gck, cck, expected) in VECTORS {
            assert_eq!(ta71(gck, cck), *expected);
        }
    }

    const GCK_VECTORS: &[([u8; 10], u16, u16, [u8; 16], [u8; 15])] = &[
        (
            [0x00; 10],
            0xa397,
            0x1f5d,
            [
                0x63, 0x59, 0x38, 0xac, 0xe8, 0x1f, 0x6b, 0x67, 0x82, 0xa6, 0xfa, 0x46, 0xae, 0x4f,
                0x7f, 0x69,
            ],
            [
                0x1c, 0xcf, 0x9c, 0x6b, 0xa8, 0x5c, 0x5b, 0x45, 0x60, 0xf9, 0xcf, 0x5c, 0x63, 0xb0,
                0xdc,
            ],
        ),
        (
            [0x63, 0x09, 0x5a, 0xeb, 0x26, 0xf0, 0xe7, 0x26, 0x28, 0xd0],
            0x8fbc,
            0xe363,
            [
                0x55, 0x36, 0xeb, 0x46, 0xa6, 0x02, 0xe7, 0x80, 0x49, 0x29, 0x9d, 0x82, 0xab, 0x64,
                0x80, 0x45,
            ],
            [
                0xc9, 0x35, 0x95, 0xa5, 0x4e, 0xcd, 0x34, 0xf9, 0xb5, 0x9a, 0xfb, 0x3a, 0x0d, 0x59,
                0x05,
            ],
        ),
        (
            [0x10, 0x6a, 0x40, 0xc6, 0xf7, 0xb0, 0x89, 0xb7, 0xac, 0x41],
            0xbec4,
            0x12a6,
            [
                0x08, 0xf6, 0x17, 0x4e, 0xc8, 0x18, 0xd2, 0xa2, 0x14, 0xf1, 0xd7, 0x53, 0x4d, 0x31,
                0x9f, 0x6c,
            ],
            [
                0x03, 0x52, 0x0f, 0xe9, 0x75, 0x7b, 0x66, 0x83, 0x0b, 0x36, 0xb1, 0x3b, 0x7c, 0xe5,
                0xb4,
            ],
        ),
        (
            [0xc3, 0xc6, 0x82, 0xda, 0xd8, 0xaa, 0x33, 0xa2, 0xce, 0x6b],
            0x1f8b,
            0xce89,
            [
                0xc2, 0x71, 0x13, 0x63, 0xd3, 0x6d, 0x4f, 0xbf, 0xc9, 0xf5, 0xcf, 0x73, 0xb8, 0xb4,
                0xdd, 0x35,
            ],
            [
                0xc8, 0x6a, 0x1d, 0x03, 0x2c, 0x97, 0xbb, 0x86, 0x7a, 0x30, 0x2f, 0x35, 0xdf, 0x7e,
                0x93,
            ],
        ),
    ];

    #[test]
    fn vectors_ta81_ta82() {
        for (unsealed, gck_vn, gck_n, key, sealed) in GCK_VECTORS {
            assert_eq!(ta81(unsealed, *gck_vn, *gck_n, key), *sealed);
            assert_eq!(ta82(sealed, *gck_vn, key), Ok((*unsealed, *gck_n)));
            assert_eq!(
                ta82_unsafe(sealed, *gck_vn, key),
                (*unsealed, false, *gck_n)
            );
        }
    }

    #[test]
    fn ta82_detects_manipulation() {
        let (_, gck_vn, _, key, sealed) = &GCK_VECTORS[1];

        for byte in 0..15 {
            let mut corrupted = *sealed;
            corrupted[byte] ^= 0x01;

            assert_eq!(
                ta82(&corrupted, *gck_vn, key),
                Err(ManipulationError),
                "flipping byte {byte} went undetected"
            );
        }
    }

    const GSKO_VECTORS: &[([u8; 12], u16, [u8; 16], [u8; 15])] = &[
        (
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0xdc,
            ],
            0xa397,
            [
                0x63, 0x59, 0x38, 0xac, 0xe8, 0x1f, 0x6b, 0x67, 0x82, 0xa6, 0xfa, 0x46, 0xae, 0x4f,
                0x7f, 0x69,
            ],
            [
                0x1c, 0xcf, 0x9c, 0x6b, 0xa8, 0x5c, 0x5b, 0xc7, 0xe0, 0x7b, 0x04, 0x21, 0xf2, 0xc3,
                0x8a,
            ],
        ),
        (
            [
                0x63, 0x09, 0x5a, 0xeb, 0x26, 0xf0, 0xe7, 0x26, 0x28, 0xd0, 0x59, 0x05,
            ],
            0x8fbc,
            [
                0x55, 0x36, 0xeb, 0x46, 0xa6, 0x02, 0xe7, 0x80, 0x49, 0x29, 0x9d, 0x82, 0xab, 0x64,
                0x80, 0x45,
            ],
            [
                0xc9, 0x35, 0x95, 0xa5, 0x4e, 0xcd, 0x34, 0x16, 0x13, 0xd0, 0xcf, 0x87, 0x03, 0xeb,
                0xac,
            ],
        ),
        (
            [
                0x10, 0x6a, 0x40, 0xc6, 0xf7, 0xb0, 0x89, 0xb7, 0xac, 0x41, 0xe5, 0xb4,
            ],
            0xbec4,
            [
                0x08, 0xf6, 0x17, 0x4e, 0xc8, 0x18, 0xd2, 0xa2, 0x14, 0xf1, 0xd7, 0x53, 0x4d, 0x31,
                0x9f, 0x6c,
            ],
            [
                0x03, 0x52, 0x0f, 0xe9, 0x75, 0x7b, 0x66, 0x9d, 0x93, 0xf6, 0x57, 0x5f, 0xee, 0x6f,
                0x9c,
            ],
        ),
        (
            [
                0xc3, 0xc6, 0x82, 0xda, 0xd8, 0xaa, 0x33, 0xa2, 0xce, 0x6b, 0x7e, 0x93,
            ],
            0x1f8b,
            [
                0xc2, 0x71, 0x13, 0x63, 0xd3, 0x6d, 0x4f, 0xbf, 0xc9, 0xf5, 0xcf, 0x73, 0xb8, 0xb4,
                0xdd, 0x35,
            ],
            [
                0xc8, 0x6a, 0x1d, 0x03, 0x2c, 0x97, 0xbb, 0x94, 0xb0, 0x01, 0x8f, 0xe5, 0x50, 0x7b,
                0xa7,
            ],
        ),
    ];

    #[test]
    fn vectors_ta91_ta92() {
        for (unsealed, gsko_vn, key, sealed) in GSKO_VECTORS {
            assert_eq!(ta91(unsealed, *gsko_vn, key), *sealed);
            assert_eq!(ta92(sealed, *gsko_vn, key), Ok(*unsealed));
            assert_eq!(ta92_unsafe(sealed, *gsko_vn, key), (*unsealed, false));
        }
    }

    #[test]
    fn ta92_detects_manipulation() {
        let (_, gsko_vn, key, sealed) = &GSKO_VECTORS[1];

        for byte in 0..15 {
            let mut corrupted = *sealed;
            corrupted[byte] ^= 0x01;

            assert_eq!(
                ta92(&corrupted, *gsko_vn, key),
                Err(ManipulationError),
                "flipping byte {byte} went undetected"
            );
        }
    }
}
