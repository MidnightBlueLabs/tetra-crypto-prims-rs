# tetra-crypto-prims

Native Rust implementations of the TETRA air interface ciphers, authentication
and key management cryptographic primitives. Currently implemented:

- TEA1, TEA2, TEA3 Air Interface Encryption algorithms
- TAA1 authentication and key management primitives

TEA4, as well as the newer TEA5, TEA6, TEA7 algorithms and the TAA2 suite of 
algorithms are not yet implemented, due to a lack of public test vectors. These
may still be added in a future revision.

## Not all of these algorithms can be deemed secure

This crate exists for interoperability with deployed TETRA networks and for
research into them. Some algorithms were found to be weak:

Notably, **TEA1** [contains a backdoor](https://midnightblue.nl/research/tetraburst), reducing it's effective cryptographic
strenght to 32 bits, while using an 80-bit key. Keys can be recovered in seconds.

The implementations are optimized for readability, not for performance or side-channel resilience. 

## Usage

```rust
use tetra_crypto_prims::tea2;

let key = [0u8; 10];
let mut keystream = [0u8; 10];
tea2::generate(&mut keystream, 0x12345678, &key);
```

Unsealing operations return a `Result`, because the recovered value is only
trustworthy if its embedded redundancy check passes:

```rust
use tetra_crypto_prims::taa1;

let sealed = [0u8; 15];
let cck_id = 0u16;
let dck = [0u8; 10];
match taa1::ta32(&sealed, cck_id, &dck) {
    Ok(cck) => { /* use cck */ }
    Err(_) => { /* wrong key, or the sealed CCK was modified */ }
}
```

Each of those has a `*_unsafe` counterpart (`ta32_unsafe`, `ta52_unsafe`,
`ta82_unsafe`, `ta92_unsafe`) that returns the recovered bytes together with the
raw manipulation flag. They are intended for analysing malformed or
deliberately corrupted traffic; a value returned with the flag set must never be
used as key material.

## Features

The crate is `#![no_std]` and performs no allocation.

- `tea1`, `tea2`, `tea3` (on by default) — compile in the respective air
  interface encryption algorithm. TAA1 and HURDLE are always available; build
  with `default-features = false` for authentication and key management only.

## Test vectors

The test suite is built from the vectors published in
[`tests.c`](https://github.com/MidnightBlueLabs/TETRA_crypto/blob/main/tests.c)
of the reference C implementation, plus round-trip and manipulation-detection
tests for each sealing primitive.

```console
cargo test
cargo test --no-default-features
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
