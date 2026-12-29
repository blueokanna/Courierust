//! GCM authenticated encryption (NIST SP 800-38D) with 96-bit nonces,
//! as used by the TLS 1.3 AES-GCM suites.
//!
//! The GF(2^128) multiplication follows the NIST convention: the
//! 128-bit block is a polynomial with the *leftmost* bit as x^0, so
//! the multiply is the shift-right algorithm with reduction
//! R = 11100001 || 0^120 (x^128 + x^7 + x^2 + x + 1).

use super::aes::Aes;
use alloc::vec::Vec;

/// Tag length in bytes (16 for TLS).
pub const TAG_LEN: usize = 16;

/// Reduction mask for NIST's shift-right field representation.
const R: u128 = 0xe1 << 120;

/// Multiply two field elements in the GCM representation (NIST SP
/// 800-38D Algorithm 1). `a` is consumed from its leftmost bit (x^0)
/// down to its rightmost bit (x^127).
///
/// Both data-dependent decisions — "xor in `v`" and "reduce after the
/// shift" — are taken with arithmetic masks instead of branches. `v`
/// carries the hash subkey H and its iterates, so a branch here makes the
/// reduction schedule a function of H, and recovering H is enough to
/// forge tags for the whole connection. The loop itself is a fixed 128
/// iterations, so the only variable cost left is the mask value itself.
fn gf_mul(a: u128, b: u128) -> u128 {
    let mut z = 0u128;
    let mut v = b;
    for i in (0..128).rev() {
        let bit = (a >> i) & 1;
        z ^= v & bit.wrapping_neg(); // all-ones when the bit is set
        let lsb = v & 1;
        v >>= 1;
        v ^= R & lsb.wrapping_neg();
    }
    z
}

/// GHASH over AAD and ciphertext, plus the 64-bit length block.
fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    #[cfg(target_arch = "x86_64")]
    if let Some(hash) = hardware::hash(h, aad, ct) {
        return hash;
    }
    ghash_portable(h, aad, ct)
}

fn ghash_portable(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    hash_blocks(aad, ct, |block| y = gf_mul(y ^ block, h));
    y
}

#[inline]
fn hash_blocks(aad: &[u8], ct: &[u8], mut process: impl FnMut(u128)) {
    padded_blocks(aad, &mut process);
    padded_blocks(ct, &mut process);
    process(length_block(aad, ct));
}

#[inline]
fn padded_blocks(data: &[u8], mut process: impl FnMut(u128)) {
    let mut chunks = data.chunks_exact(16);
    for block in &mut chunks {
        process(u128::from_be_bytes(
            block.try_into().expect("complete GHASH block"),
        ));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut block = [0u8; 16];
        block[..tail.len()].copy_from_slice(tail);
        process(u128::from_be_bytes(block));
    }
}

fn length_block(aad: &[u8], ct: &[u8]) -> u128 {
    let la = (aad.len() as u128) * 8;
    let lc = (ct.len() as u128) * 8;
    (la << 64) | lc
}

#[cfg(target_arch = "x86_64")]
mod hardware;

/// Increment the low 32 bits of a counter block (J0 inc32).
#[inline]
fn inc32(v: u128) -> u128 {
    let low = (v & 0xffff_ffff) as u32;
    (v & !0xffff_ffffu128) | ((low.wrapping_add(1)) as u128)
}

fn cipher_block(aes: &Aes, v: u128) -> u128 {
    let mut block = v.to_be_bytes();
    aes.encrypt_block(&mut block);
    u128::from_be_bytes(block)
}

/// XOR the input with the same GCTR keystream for sealing and opening.
/// Only the last, partial block needs a byte-wise path.
fn gctr(aes: &Aes, j0: u128, data: &mut [u8]) {
    let mut counter = inc32(j0);
    #[cfg(target_arch = "x86_64")]
    let data = {
        let done = aes.xor_counters(counter, data);
        let low = (counter as u32).wrapping_add((done / 16) as u32);
        counter = (counter & !0xffff_ffffu128) | u128::from(low);
        &mut data[done..]
    };
    let mut blocks = data.chunks_exact_mut(16);
    for block in &mut blocks {
        let block: &mut [u8; 16] = block.try_into().expect("complete GCTR block");
        *block = (u128::from_be_bytes(*block) ^ cipher_block(aes, counter)).to_be_bytes();
        counter = inc32(counter);
    }
    let tail = blocks.into_remainder();
    if !tail.is_empty() {
        let key = cipher_block(aes, counter).to_be_bytes();
        for (byte, mask) in tail.iter_mut().zip(key) {
            *byte ^= mask;
        }
    }
}

struct Context {
    aes: Aes,
    j0: u128,
}

impl Context {
    fn new(key: &[u8], iv: &[u8; 12]) -> Option<Self> {
        let aes = Aes::new(key)?;
        let mut counter = [0u8; 16];
        counter[..12].copy_from_slice(iv);
        counter[15] = 1;
        Some(Self {
            aes,
            j0: u128::from_be_bytes(counter),
        })
    }

    fn tag(&self, aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let h = cipher_block(&self.aes, 0);
        let y = ghash(h, aad, ciphertext);
        (cipher_block(&self.aes, self.j0) ^ y).to_be_bytes()
    }

    fn apply(&self, data: &mut [u8]) {
        gctr(&self.aes, self.j0, data);
    }
}

/// GCM seal. `key` is 16 or 32 bytes; `iv` is 12 bytes.
pub fn seal(key: &[u8], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Context::new(key, iv)?;
    let mut sealed = Vec::with_capacity(plaintext.len().checked_add(TAG_LEN)?);
    sealed.extend_from_slice(plaintext);
    cipher.apply(&mut sealed);
    let tag = cipher.tag(aad, &sealed);
    sealed.extend_from_slice(&tag);
    Some(sealed)
}

/// GCM open: verify the tag and return the plaintext.
pub fn open(key: &[u8], iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (ct, tag) = sealed.split_at(sealed.len().checked_sub(TAG_LEN)?);
    let cipher = Context::new(key, iv)?;
    if !super::constant_time_eq(&cipher.tag(aad, ct), tag) {
        return None;
    }
    let mut plaintext = ct.to_vec();
    cipher.apply(&mut plaintext);
    Some(plaintext)
}

pub(crate) fn seal_in_place(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &mut [u8],
) -> Option<[u8; TAG_LEN]> {
    let cipher = Context::new(key, iv)?;
    cipher.apply(plaintext);
    Some(cipher.tag(aad, plaintext))
}

/// Authenticate before overwriting ciphertext with the decrypted payload.
pub(crate) fn open_in_place(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    sealed: &mut [u8],
) -> Option<usize> {
    let (ct, tag) = sealed.split_at_mut(sealed.len().checked_sub(TAG_LEN)?);
    let cipher = Context::new(key, iv)?;
    if !super::constant_time_eq(&cipher.tag(aad, ct), tag) {
        return None;
    }
    cipher.apply(ct);
    Some(ct.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_place_open_keeps_the_input_on_failed_authentication() {
        let key = [0x42; 16];
        let iv = [0x24; 12];
        let mut wire = seal(&key, &iv, b"aad", &[7; 65]).unwrap();
        let sealed = wire.clone();
        assert_eq!(open_in_place(&key, &iv, b"other", &mut wire), None);
        assert_eq!(wire, sealed);
        assert_eq!(open_in_place(&key, &iv, b"aad", &mut wire), Some(65));
        assert_eq!(&wire[..65], &[7; 65]);
    }

    #[test]
    fn batched_counter_output_matches_single_blocks() {
        let data = (0..16_385).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let key = [0xa7; 32];
        for key_len in [16, 32] {
            let aes = Aes::new(&key[..key_len]).unwrap();
            let j0 = 0x123456789abcdef012345678fffffffd_u128;
            let mut expected = Vec::new();
            let mut counter = j0;
            for chunk in data.chunks(16) {
                counter = inc32(counter);
                let mask = cipher_block(&aes, counter).to_be_bytes();
                expected.extend(chunk.iter().zip(mask).map(|(&byte, mask)| byte ^ mask));
            }
            for len in [
                0, 1, 15, 16, 63, 64, 65, 79, 80, 127, 128, 311, 16_383, 16_384, 16_385,
            ] {
                let mut actual = vec![0x7a];
                actual.extend_from_slice(&data[..len]);
                actual.push(0x7a);
                gctr(&aes, j0, &mut actual[1..=len]);
                assert_eq!(actual[0], 0x7a);
                assert_eq!(actual[len + 1], 0x7a);
                assert_eq!(&actual[1..=len], &expected[..len]);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn carryless_product_matches_all_field_basis_pairs() {
        if !hardware::available() {
            return;
        }
        for left in 0..128 {
            for right in 0..128 {
                let a = 1u128 << left;
                let b = 1u128 << right;
                assert_eq!(
                    hardware::multiply(a, b),
                    gf_mul(a, b),
                    "basis {left}, {right}"
                );
            }
        }
        let mut state = 0x9e3779b97f4a7c15d1b54a32d192ed03u128;
        for _ in 0..2048 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let other = state.rotate_left(53) ^ u128::MAX;
            assert_eq!(hardware::multiply(state, other), gf_mul(state, other));
        }
    }

    #[test]
    fn dispatched_ghash_matches_portable_for_partial_and_large_blocks() {
        for aad_len in [0, 1, 13, 16, 20, 33] {
            let aad = vec![0xa7; aad_len];
            for size in [
                0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024, 16_384,
                16_385, 65_536,
            ] {
                let bytes = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
                let h = 0x66e94bd4ef8a2c3b884cfa59ca342b2eu128;
                assert_eq!(ghash(h, &aad, &bytes), ghash_portable(h, &aad, &bytes));
            }
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn gcm_nist_vector_1() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let sealed = seal(&key, &iv, b"", b"").unwrap();
        assert_eq!(sealed, hex("58e2fccefa7e3061367f1d57a4e7455a"));
        assert_eq!(open(&key, &iv, b"", &sealed).unwrap(), b"");
    }

    #[test]
    fn gcm_nist_vector_2() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let pt = [0u8; 16];
        let sealed = seal(&key, &iv, b"", &pt).unwrap();
        assert_eq!(
            sealed,
            hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
        );
        assert_eq!(open(&key, &iv, b"", &sealed).unwrap(), pt);
    }

    #[test]
    fn gcm_nist_vector_3() {
        let key = hex("feffe9928665731c6d6a8f9467308308");
        let iv = hex("cafebabefacedbaddecaf888");
        let pt = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let mut k = [0u8; 16];
        k.copy_from_slice(&key);
        let mut ivv = [0u8; 12];
        ivv.copy_from_slice(&iv);
        let sealed = seal(&k, &ivv, b"", &pt).unwrap();
        assert_eq!(
            sealed,
            hex(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985\
                 4d5c2af327cd64a62cf35abd2ba6fab4"
            )
        );
        assert_eq!(open(&k, &ivv, b"", &sealed).unwrap(), pt);
    }

    #[test]
    fn gcm_rejects_tamper() {
        let key = [1u8; 16];
        let iv = [2u8; 12];
        let sealed = seal(&key, &iv, b"aad", b"hello world").unwrap();
        assert!(open(&key, &iv, b"aad", &sealed).is_some());
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(open(&key, &iv, b"aad", &bad).is_none());
        assert!(open(&key, &iv, b"other", &sealed).is_none());
    }
}
