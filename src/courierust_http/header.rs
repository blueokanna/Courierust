//! Header names, values and an order-preserving header map.
//!
//! Order preservation matters for HTTP/2 (header blocks are order
//! sensitive) and for browser-fingerprint-accurate emission.

use crate::courierust_bytes::Bytes;
use crate::courierust_error::{Error, Result};
use crate::courierust_http::is_token;
use crate::shared::Shared;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// HPACK and QPACK use the never-indexed representation for credentials.
pub(crate) const SENSITIVE_NAMES: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
];

/// Case-insensitive ASCII equality for header names (RFC 9110 §5.1).
#[inline]
pub(crate) fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether every byte of `value` may appear in an HTTP field value.
///
/// The per-byte class is RFC 9110 §5.5 (`field-vchar = VCHAR / obs-text`,
/// plus SP and HTAB, which appear inside `field-content`): visible ASCII
/// `0x20..=0x7E` and `0x80..=0xFF`. Everything else is rejected — CR and
/// LF because in HTTP/1 a value carrying one is not a value but a second
/// message (request splitting), NUL and DEL because no field grammar
/// admits them.
///
/// This is the character rule, not the whole of RFC 9113 §8.2.1: the
/// remaining requirement there is positional (a value must not *start*
/// or *end* with SP/HTAB), which normalizes a value rather than making
/// it dangerous to forward, so it is not enforced here.
///
/// HTTP/2 and HTTP/3 need this check as much as HTTP/1 does. RFC 9113
/// §8.2.1 lists `NUL`, `LF` and `CR` in a field value among the
/// conditions an implementation MUST treat as malformed, and RFC 9114
/// §10.3 repeats it for HTTP/3 in so many words: such a value can be
/// "exploited by an attacker if [it is] translated verbatim" into
/// HTTP/1. Without the check, a value that a downstream HTTP/1 hop
/// would reject crosses the h2/h3 boundary and only fails there — where
/// it is a smuggling primitive, not a local typo.
#[inline]
pub fn is_valid_field_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&c| c == b'\t' || (0x20..=0x7e).contains(&c) || c >= 0x80)
}

/// An HTTP header field name. Invariant: a lowercase token (RFC 9110
/// tchar set), so equality is a plain byte comparison.
#[derive(Clone)]
pub struct HeaderName(NameStorage);

// Use the space already needed for a tagged string slice. Parsed names such
// as content-length fit inline on 64-bit targets. No global interning table.
const INLINE_NAME: usize = 3 * core::mem::size_of::<usize>() - 2;

#[derive(Clone)]
enum NameStorage {
    Static(&'static str),
    Inline { len: u8, bytes: [u8; INLINE_NAME] },
    Shared(Shared<str>),
}

impl PartialEq for HeaderName {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for HeaderName {}

impl PartialOrd for HeaderName {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeaderName {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl core::hash::Hash for HeaderName {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl HeaderName {
    /// Parse and validate from bytes; lowercases on success.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if !is_token(b) {
            return Err(Error::invalid_header_name());
        }
        Self::normalized(b)
    }

    fn normalized(b: &[u8]) -> Result<Self> {
        if b.len() <= INLINE_NAME {
            let mut bytes = [0; INLINE_NAME];
            bytes[..b.len()].copy_from_slice(b);
            bytes[..b.len()].make_ascii_lowercase();
            return Ok(Self(NameStorage::Inline {
                len: b.len() as u8,
                bytes,
            }));
        }
        let text = core::str::from_utf8(b)?;
        let shared = if b.iter().any(u8::is_ascii_uppercase) {
            Shared::from(text.to_ascii_lowercase())
        } else {
            Shared::from(text)
        };
        Ok(Self(NameStorage::Shared(shared)))
    }

    /// A static header name, validated at construction.
    #[inline]
    pub fn from_static(s: &'static str) -> Self {
        assert!(is_token(s.as_bytes()), "invalid static header name");
        if s.as_bytes().iter().any(u8::is_ascii_uppercase) {
            Self::normalized(s.as_bytes()).expect("validated ASCII token")
        } else {
            Self(NameStorage::Static(s))
        }
    }

    /// Parse a header name as it appears in an HPACK block: HTTP/2
    /// pseudo-headers (`:name`) are allowed as a leading colon followed
    /// by a token, and regular names must be lowercase tokens.
    pub fn from_hpack_bytes(b: &[u8]) -> Result<Self> {
        let token = b.strip_prefix(b":").unwrap_or(b);
        if !is_token(token) || token.iter().any(u8::is_ascii_uppercase) {
            return Err(Error::invalid_header_name());
        }
        Self::normalized(b)
    }

    /// A known lowercase header name (no validation). Allows a leading
    /// `:` for HTTP/2 pseudo-headers.
    #[inline]
    pub fn from_lowercase(s: &'static str) -> Self {
        debug_assert!({
            let b = s.as_bytes();
            let rest = if b.first() == Some(&b':') { &b[1..] } else { b };
            !rest.is_empty()
                && rest
                    .iter()
                    .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_.~".contains(&c))
        });
        Self(NameStorage::Static(s))
    }

    /// The name as a string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            NameStorage::Static(s) => s,
            NameStorage::Shared(s) => s,
            NameStorage::Inline { .. } => {
                core::str::from_utf8(self.as_bytes()).expect("ASCII token")
            }
        }
    }

    /// The name as bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            NameStorage::Static(s) => s.as_bytes(),
            NameStorage::Shared(s) => s.as_bytes(),
            NameStorage::Inline { len, bytes } => &bytes[..*len as usize],
        }
    }

    /// Whether this is an HTTP/2 pseudo-header (`:name`).
    #[inline]
    pub fn is_pseudo(&self) -> bool {
        self.as_bytes().first() == Some(&b':')
    }
}

impl fmt::Display for HeaderName {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HeaderName({})", self.as_str())
    }
}

impl core::str::FromStr for HeaderName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_bytes(s.as_bytes())
    }
}

impl From<&'static str> for HeaderName {
    fn from(s: &'static str) -> Self {
        Self::from_static(s)
    }
}

impl From<HeaderName> for String {
    fn from(n: HeaderName) -> Self {
        n.as_str().into()
    }
}

/// An HTTP header field value: visible ASCII or obs-text (RFC 9110
/// §5.5). No CR, LF or NUL is permitted.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HeaderValue(Bytes);

impl HeaderValue {
    /// Validate and wrap bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if !is_valid_field_value(b) {
            return Err(Error::invalid_header_value());
        }
        Ok(Self(Bytes::from(b)))
    }

    /// Wrap a static value (assumed valid).
    #[inline]
    pub fn from_static(s: &'static str) -> Self {
        Self(Bytes::from_static(s.as_bytes()))
    }

    /// The value as bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The value as a UTF-8 string if valid.
    #[inline]
    pub fn to_str(&self) -> Result<&str> {
        Ok(core::str::from_utf8(self.0.as_slice())?)
    }

    /// Whether the value is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The underlying buffer.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl fmt::Display for HeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.0.as_slice()) {
            Ok(s) => f.write_str(s),
            Err(_) => write!(f, "<binary {} bytes>", self.0.len()),
        }
    }
}

impl fmt::Debug for HeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HeaderValue({:?})", self.to_str().unwrap_or("<binary>"))
    }
}

impl From<Bytes> for HeaderValue {
    fn from(b: Bytes) -> Self {
        Self(b)
    }
}

impl From<Vec<u8>> for HeaderValue {
    fn from(v: Vec<u8>) -> Self {
        Self(Bytes::from(v))
    }
}

impl From<String> for HeaderValue {
    fn from(s: String) -> Self {
        Self(Bytes::from(s))
    }
}

impl From<&str> for HeaderValue {
    fn from(s: &str) -> Self {
        Self(Bytes::from(s))
    }
}

/// An order-preserving multimap of header fields.
///
/// `insert` replaces all fields with the same name (HTTP semantics);
/// `append` adds a duplicate. Iteration is in insertion order, which the
/// HTTP/2 and fingerprint layers depend on.
#[derive(Clone, Default)]
pub struct HeaderMap {
    entries: Vec<(HeaderName, HeaderValue)>,
}

impl HeaderMap {
    /// Empty map.
    #[inline]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Empty map with capacity.
    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
        }
    }

    /// Replace all fields named `name` with a single `value`
    /// (case-insensitive). Returns the value of the last removed field.
    pub fn insert(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
        let mut removed = None;
        self.entries.retain_mut(|(n, v)| {
            if *n != name {
                return true;
            }
            removed = Some(core::mem::replace(v, HeaderValue(Bytes::new())));
            false
        });
        self.entries.push((name, value));
        removed
    }

    /// Append a field, keeping any existing fields with the same name.
    pub fn append(&mut self, name: HeaderName, value: HeaderValue) {
        self.entries.push((name, value));
    }

    /// Insert a pseudo-header, which MUST precede regular fields.
    pub fn insert_pseudo(&mut self, name: HeaderName, value: HeaderValue) {
        debug_assert!(name.is_pseudo());
        let pos = self
            .entries
            .iter()
            .position(|(n, _)| !n.is_pseudo())
            .unwrap_or(self.entries.len());
        self.entries.insert(pos, (name, value));
    }

    /// First value for `name` (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&HeaderValue> {
        self.entries
            .iter()
            .find(|(n, _)| eq_ignore_ascii_case(n.as_bytes(), name.as_bytes()))
            .map(|(_, v)| v)
    }

    /// All values for `name` (case-insensitive).
    pub fn get_all<'a>(
        &'a self,
        name: &'a str,
    ) -> impl DoubleEndedIterator<Item = &'a HeaderValue> + 'a {
        self.entries
            .iter()
            .filter(move |(n, _)| eq_ignore_ascii_case(n.as_bytes(), name.as_bytes()))
            .map(|(_, v)| v)
    }

    /// Whether `name` is present.
    pub fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Remove all fields named `name`; returns the first removed value.
    pub fn remove(&mut self, name: &str) -> Option<HeaderValue> {
        let mut removed = None;
        self.entries.retain_mut(|(n, v)| {
            if !eq_ignore_ascii_case(n.as_bytes(), name.as_bytes()) {
                return true;
            }
            if removed.is_none() {
                removed = Some(core::mem::replace(v, HeaderValue(Bytes::new())));
            }
            false
        });
        removed
    }

    /// Number of stored fields (including duplicates).
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clear all fields.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Iterate in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&HeaderName, &HeaderValue)> {
        self.entries.iter().map(|(n, v)| (n, v))
    }

    /// Mutable iterate in insertion order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&HeaderName, &mut HeaderValue)> {
        self.entries.iter_mut().map(|(n, v)| (&*n, v))
    }

    /// Iterate over values only.
    pub fn values(&self) -> impl Iterator<Item = &HeaderValue> {
        self.entries.iter().map(|(_, v)| v)
    }

    /// Collect distinct header names.
    pub fn names(&self) -> Vec<&HeaderName> {
        let mut out: Vec<&HeaderName> = Vec::new();
        for (n, _) in &self.entries {
            if !out.iter().any(|x| x.as_bytes() == n.as_bytes()) {
                out.push(n);
            }
        }
        out
    }

    /// Convert into a vector of owned pairs.
    #[inline]
    pub fn into_vec(self) -> Vec<(HeaderName, HeaderValue)> {
        self.entries
    }

    /// Borrow the underlying pairs.
    #[inline]
    pub fn as_vec(&self) -> &[(HeaderName, HeaderValue)] {
        &self.entries
    }
}

impl fmt::Debug for HeaderMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(
                self.entries
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.to_str().unwrap_or("<binary>"))),
            )
            .finish()
    }
}

impl Extend<(HeaderName, HeaderValue)> for HeaderMap {
    fn extend<T: IntoIterator<Item = (HeaderName, HeaderValue)>>(&mut self, iter: T) {
        self.entries.extend(iter);
    }
}

impl From<Vec<(HeaderName, HeaderValue)>> for HeaderMap {
    fn from(v: Vec<(HeaderName, HeaderValue)>) -> Self {
        Self { entries: v }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_storage_does_not_affect_key_identity() {
        for text in ["host", "x-custom-header-with-a-long-dynamic-name"] {
            let name = HeaderName::from_static(text);
            let dynamic = HeaderName::from_bytes(text.to_ascii_uppercase().as_bytes()).unwrap();
            assert_eq!(name, dynamic);
            assert_eq!(name.cmp(&dynamic), core::cmp::Ordering::Equal);
            assert_eq!(name.as_bytes().as_ptr(), text.as_ptr());
            if text.len() > INLINE_NAME {
                let copy = dynamic.clone();
                assert_eq!(dynamic.as_bytes().as_ptr(), copy.as_bytes().as_ptr());
            }
        }
    }

    #[test]
    fn removal_preserves_order_and_returns_the_documented_duplicate() {
        let mut map = HeaderMap::new();
        for (name, val) in [("a", "1"), ("b", "2"), ("a", "3"), ("c", "4")] {
            map.append(name.into(), val.into());
        }
        assert_eq!(map.clone().remove("A").unwrap().as_bytes(), b"1");
        assert_eq!(map.insert("A".into(), "5".into()).unwrap().as_bytes(), b"3");
        assert_eq!(
            map.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["b", "c", "a"]
        );
    }

    #[test]
    fn header_name_lowercases_and_validates() {
        assert_eq!(
            HeaderName::from_bytes(b"Content-Type").unwrap().as_str(),
            "content-type"
        );
        assert!(HeaderName::from_bytes(b"bad name").is_err());
        assert!(HeaderName::from_bytes(b"").is_err());
        for invalid in ["X-Foo", ":Method", ":", "::method"] {
            assert!(HeaderName::from_hpack_bytes(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn header_value_rejects_crlf() {
        assert!(HeaderValue::from_bytes(b"ok value").is_ok());
        assert!(HeaderValue::from_bytes(b"bad\r\nvalue").is_err());
        assert!(HeaderValue::from_bytes(b"bad\x00value").is_err());
    }

    #[test]
    fn map_insert_replace_and_append() {
        let mut m = HeaderMap::new();
        m.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("a=1"),
        );
        m.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("b=2"),
        );
        assert_eq!(m.get_all("set-cookie").count(), 2);
        m.insert(
            HeaderName::from_static("SET-COOKIE"),
            HeaderValue::from_static("c=3"),
        );
        assert_eq!(m.get_all("set-cookie").count(), 1);
        assert_eq!(m.get("set-cookie").unwrap().to_str().unwrap(), "c=3");
    }
}
