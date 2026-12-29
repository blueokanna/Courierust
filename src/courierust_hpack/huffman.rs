//! Table-driven RFC 7541 Huffman coding.
//!
//! * Encoding uses a u64 bit accumulator with whole-byte drains — one
//!   table lookup plus a shift per symbol.
//! * Decoding uses shared compile-time tables. The first 8 bits index
//!   a 256-entry root table; codes longer than 8 bits descend through
//!   additional 256-entry levels (max code length is 30 bits, so at most
//!   four levels). A symbol is resolved by a single indexed read per 8
//!   consumed bits, with no backtracking.

use crate::courierust_hpack::huffman_table::{EOS_SYMBOL, HUFFMAN};
use alloc::vec::Vec;

/// Errors produced while decoding a Huffman string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The bit sequence does not match any code.
    InvalidCode,
    /// The stream contained the EOS symbol.
    Eos,
    /// Trailing padding is not all-ones (RFC 7541 §5.2).
    InvalidPadding,
    /// The decoded output exceeded the caller-supplied cap (a Huffman
    /// decompression-bomb guard; the caller bounds `out` allocation).
    OutputLimit,
}

#[derive(Clone, Copy)]
enum Entry {
    /// Symbol and number of bits to consume in this final lookup.
    Leaf(u16, u8),
    /// Descend into another 256-entry level.
    Next(u8),
    /// No code starts here.
    Empty,
}

/// A stateless decoder sharing the RFC 7541 tables with HPACK and QPACK.
pub struct HuffmanDecoder {}

impl HuffmanDecoder {
    /// Construct a decoder without allocating.
    pub const fn new() -> Self {
        Self {}
    }

    /// Decode `src` into `out`, returning the number of bytes appended.
    /// `max_out` caps the total length of `out` after decoding; exceeding
    /// it yields [`DecodeError::OutputLimit`] (guards against Huffman
    /// decompression bombs, since the encoded length alone does not bound
    /// the decoded size).
    pub fn decode(
        &self,
        src: &[u8],
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> Result<usize, DecodeError> {
        let start = out.len();
        decode_with(src, out, max_out)?;
        Ok(out.len() - start)
    }
}

impl Default for HuffmanDecoder {
    fn default() -> Self {
        Self::new()
    }
}

// The root and the 14 distinct proper prefixes ending on octet boundaries
// in Appendix B. A change to the codebook is checked at compile time.
const TABLE_COUNT: usize = 15;
type Tables = [[Entry; 256]; TABLE_COUNT];
static LEVELS: Tables = build_levels();

const fn build_levels() -> Tables {
    let mut levels = [[Entry::Empty; 256]; TABLE_COUNT];
    let mut used = 1;
    let mut sym = 0;
    while sym < HUFFMAN.len() {
        let (code, len) = HUFFMAN[sym];
        let mut node = 0usize;
        let mut consumed = 0usize;
        while (len as usize) - consumed > 8 {
            let shift = (len as usize) - consumed - 8;
            let idx = ((code >> shift) & 0xFF) as usize;
            match levels[node][idx] {
                Entry::Next(n) => node = n as usize,
                Entry::Empty => {
                    levels[node][idx] = Entry::Next(used as u8);
                    node = used;
                    used += 1;
                }
                Entry::Leaf(..) => panic!("Huffman prefix collision"),
            }
            consumed += 8;
        }
        let rem = (len as usize) - consumed;
        let shift = 8 - rem;
        let idx_base = ((code & ((1u32 << rem) - 1)) << shift) as usize;
        let span = 1usize << shift;
        let mut i = 0;
        while i < span {
            assert!(matches!(levels[node][idx_base + i], Entry::Empty));
            levels[node][idx_base + i] = Entry::Leaf(sym as u16, rem as u8);
            i += 1;
        }
        sym += 1;
    }
    assert!(used == TABLE_COUNT);
    levels
}

/// Length including padding, only when a literal benefits from compression.
pub(crate) fn shorter_len(src: &[u8]) -> Option<usize> {
    let bits = src.iter().try_fold(0usize, |sum, &b| {
        sum.checked_add(HUFFMAN[b as usize].1 as usize)
    })?;
    let len = bits.div_ceil(8);
    (len < src.len()).then_some(len)
}

/// Encode `src` with the static Huffman code, appending EOS-compatible
/// padding, into `out`. Returns the number of bytes appended.
pub fn encode(src: &[u8], out: &mut Vec<u8>) -> usize {
    let start = out.len();
    encode_into(src, |byte| out.push(byte));
    out.len() - start
}

pub(super) fn encode_into(src: &[u8], mut emit: impl FnMut(u8)) {
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &b in src {
        let (code, len) = HUFFMAN[b as usize];
        acc = (acc << len) | code as u64;
        nbits += len as u32;
        while nbits >= 8 {
            nbits -= 8;
            emit((acc >> nbits) as u8);
        }
    }
    if nbits > 0 {
        let pad = 8 - nbits;
        // EOS's most significant bits are all ones, so padding is ones.
        let v = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
        emit(v);
    }
}

/// Decode a Huffman string into `out`. Validates padding per RFC 7541
/// §5.2. Returns the number of bytes appended.
///
/// Use [`HuffmanDecoder::decode`] to limit the total output size.
pub fn decode(src: &[u8], out: &mut Vec<u8>) -> Result<usize, DecodeError> {
    // Safe default cap: RFC 7541 Huffman expands by at most ~1.6× (each
    // output symbol is ≥ 5 bits, codes ≤ 30 bits), so 2× the encoded
    // length bounds any valid decode. Callers with a tighter budget pass
    // their own cap via [`HuffmanDecoder::decode`].
    let max_out = out.len().saturating_add(src.len().saturating_mul(2));
    HuffmanDecoder::new().decode(src, out, max_out)
}

fn decode_with(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), DecodeError> {
    let mut src = src.iter();
    // The low `bits` bits are unread. At most seven remain before refill.
    let mut window = 0u16;
    let mut bits = 0u8;
    let mut node = 0usize;
    loop {
        if bits < 8 {
            if let Some(&byte) = src.next() {
                window = (window << 8) | byte as u16;
                bits += 8;
            } else if node == 0 && window & ((1 << bits) - 1) == (1 << bits) - 1 {
                // Padding is at most seven ones starting at a code boundary.
                return Ok(());
            }
        }
        let index = if bits >= 8 {
            window >> (bits - 8)
        } else {
            window << (8 - bits)
        };
        match LEVELS[node][index as u8 as usize] {
            Entry::Leaf(sym, len) if len <= bits => {
                if sym as usize == EOS_SYMBOL {
                    return Err(DecodeError::Eos);
                }
                if out.len() >= max_out {
                    return Err(DecodeError::OutputLimit);
                }
                out.push(sym as u8);
                bits -= len;
                node = 0;
            }
            Entry::Next(n) if bits >= 8 => {
                bits -= 8;
                node = n as usize;
            }
            _ => return Err(DecodeError::InvalidCode),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let mut enc = Vec::new();
        let written = encode(data, &mut enc);
        assert_eq!(written, enc.len());
        assert_eq!(shorter_len(data), (written < data.len()).then_some(written));
        let mut dec = Vec::new();
        if let Err(e) = decode(&enc, &mut dec) {
            panic!("data={data:?} enc={enc:02x?} err={e:?}");
        }
        assert_eq!(dec, data);
    }

    #[test]
    fn roundtrip_ascii() {
        roundtrip(b"www.example.com");
        roundtrip(b"GET /index.html HTTP/1.1\r\n");
        roundtrip(b"custom-key: custom-value");
        roundtrip(b"Mon, 21 Oct 2013 20:13:22 GMT");
        roundtrip(b"https://www.example.com");
    }

    #[test]
    fn roundtrip_all_bytes() {
        let all: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        roundtrip(&all);
    }

    #[test]
    fn roundtrip_long_and_binary() {
        let long = vec![b'a'; 4096];
        roundtrip(&long);
        let binary: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        roundtrip(&binary);
    }

    #[test]
    fn rfc_example_authority() {
        // RFC 7541 C.4.1: :authority = www.example.com -> f1e3c2e5f23a6ba0ab90f4ff
        let hex: Vec<u8> = (0..12)
            .map(|i| {
                [
                    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
                ][i]
            })
            .collect();
        let mut out = Vec::new();
        decode(&hex, &mut out).unwrap();
        assert_eq!(out, b"www.example.com");
    }

    #[test]
    fn roundtrip_crlf() {
        roundtrip(b"\r\n");
        roundtrip(b"a\r\n");
        roundtrip(b"GET /\r\n");
        roundtrip(b"\r\n\r\n");
    }

    #[test]
    fn encode_matches_rfc_example() {
        // Encode "www.example.com" and compare with the RFC C.4.1 hex.
        let mut enc = Vec::new();
        encode(b"www.example.com", &mut enc);
        let expected: Vec<u8> = vec![
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(enc, expected);
    }

    #[test]
    fn rejects_eos_and_padding() {
        // EOS is 30 ones; a string of 0xff 0xff 0xff 0xfc-ish decodes to EOS.
        let eos_encoded = [0xffu8, 0xff, 0xff, 0xff];
        let mut out = Vec::new();
        assert!(decode(&eos_encoded, &mut out).is_err());
        // A single byte 0xff has 8 leading ones: prefix of EOS => InvalidCode
        let mut out2 = Vec::new();
        assert!(decode(&[0xff], &mut out2).is_err());
        // 'a' followed by eleven ones crosses a table boundary. Only the
        // three padding bits in the first byte are allowed.
        assert_eq!(decode(&[0x1f], &mut Vec::new()), Ok(1));
        assert!(decode(&[0x1f, 0xff], &mut Vec::new()).is_err());
        assert!(decode(&[0x1f, 0xff, 0xff], &mut Vec::new()).is_err());
    }

    #[test]
    fn append_counts_exclude_the_prefix_and_decoder_has_no_storage() {
        assert_eq!(core::mem::size_of::<HuffmanDecoder>(), 0);
        let mut out = vec![1; 4096];
        let mut encoded = vec![2; 7];
        assert_eq!(encode(b"www.example.com", &mut encoded), 12);
        assert_eq!(decode(&encoded[7..], &mut out), Ok(15));
        assert_eq!(&out[4096..], b"www.example.com");
    }

    #[test]
    fn decode_honors_output_cap() {
        // A caller-supplied cap tighter than the decoded size must abort
        // with OutputLimit (decompression-bomb guard).
        let mut enc = Vec::new();
        encode(b"www.example.com", &mut enc);
        let mut out = Vec::new();
        // The full decode needs 14 bytes; a cap of 4 must fail.
        let err = HuffmanDecoder::new().decode(&enc, &mut out, 4);
        assert_eq!(err, Err(DecodeError::OutputLimit));
        assert!(out.len() <= 4, "output must not grow past the cap");
        // A generous cap succeeds.
        let mut out2 = Vec::new();
        HuffmanDecoder::new().decode(&enc, &mut out2, 1024).unwrap();
        assert_eq!(out2, b"www.example.com");
    }

    #[test]
    fn decode_never_panics_on_arbitrary_input() {
        let decoder = HuffmanDecoder::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut xorshift = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 0..=64usize {
            for _ in 0..2_000 {
                let input: Vec<u8> = (0..len).map(|_| (xorshift() & 0xff) as u8).collect();
                let cap = input.len().saturating_mul(2).max(1024);
                let mut out = Vec::new();
                let _ = decoder.decode(&input, &mut out, cap);
                assert!(
                    out.len() <= cap,
                    "output exceeded cap: len={} cap={}",
                    out.len(),
                    cap
                );
            }
        }
    }

    #[test]
    fn table_is_prefix_free() {
        use crate::courierust_hpack::huffman_table::HUFFMAN;
        // A shorter code must never be a prefix of a longer code.
        for (i, &(c1, l1)) in HUFFMAN.iter().enumerate() {
            for (j, &(c2, l2)) in HUFFMAN.iter().enumerate() {
                if i != j && l1 < l2 {
                    // c2's top l1 bits equal c1?
                    let prefix = c2 >> (l2 - l1);
                    assert_ne!(
                        prefix, c1,
                        "symbol {i} (len {l1}) is a prefix of symbol {j} (len {l2})"
                    );
                }
            }
        }
    }

    #[test]
    fn kraft_sum_is_one() {
        use crate::courierust_hpack::huffman_table::HUFFMAN;
        // Sum of 2^-len over all symbols must equal 1 for a complete code.
        let mut acc: f64 = 0.0;
        for &(_, len) in HUFFMAN.iter() {
            acc += 2f64.powi(-(len as i32));
        }
        assert!((acc - 1.0).abs() < 1e-12, "kraft sum = {acc}");
    }
}
