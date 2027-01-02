//! Shared byte/text codecs used by the control and data planes.

/// Lowercase hex encoding.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a base64 payload accepting standard or URL-safe alphabets,
/// surrounding whitespace, and embedded line breaks.
#[must_use]
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let compact: String = input
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE,
    ] {
        if let Ok(bytes) = engine.decode(&compact) {
            return Some(bytes);
        }
    }
    None
}

/// Percent-decode a path component sequence (mirrors Go `url.URL.Path`).
#[must_use]
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode one ASCII hex digit into its 0..=15 value.
#[must_use]
pub fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Find the first occurrence of `needle` in `haystack`.
#[must_use]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Shorten an OID string to at most 12 Unicode scalar values for concise
/// display. Character-safe for arbitrary UTF-8 input.
#[must_use]
pub fn short_oid(oid: &str) -> String {
    if oid.chars().count() > 12 {
        oid.chars().take(12).collect()
    } else {
        oid.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_covers_empty_single_bytes_and_lowercase() {
        assert_eq!(hex_encode(b""), "");
        assert_eq!(hex_encode(&[0x00]), "00");
        assert_eq!(hex_encode(&[0x0f]), "0f");
        assert_eq!(hex_encode(&[0xff]), "ff");
        assert_eq!(
            hex_encode(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x9a]),
            "deadbeef019a"
        );
    }

    #[test]
    fn hex_val_accepts_all_hex_digits_and_rejects_boundaries() {
        for (expected, b) in (0u8..=9).zip(b'0'..=b'9') {
            assert_eq!(hex_val(b), Some(expected));
        }
        for (expected, b) in (10u8..=15).zip(b'a'..=b'f') {
            assert_eq!(hex_val(b), Some(expected));
        }
        for (expected, b) in (10u8..=15).zip(b'A'..=b'F') {
            assert_eq!(hex_val(b), Some(expected));
        }
        for invalid in [b'/', b':', b'@', b'G', b'`', b'g', 0x00, 0xff] {
            assert_eq!(hex_val(invalid), None, "unexpected match for {invalid:#x}");
        }
    }

    #[test]
    fn base64_decode_supports_standard_urlsafe_whitespace_and_rejects_invalid() {
        assert_eq!(base64_decode(""), Some(Vec::new()));
        // Standard alphabet (`+` and `/`).
        assert_eq!(base64_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
        // URL-safe alphabet (`-` and `_`).
        assert_eq!(base64_decode("-_-_"), Some(vec![0xfb, 0xff, 0xbf]));
        // Embedded spaces, tabs, and newlines.
        assert_eq!(
            base64_decode("  aGVs\n\tbG8g\r\nd29ybGQ=  "),
            Some(b"hello world".to_vec())
        );
        // Invalid inputs return None.
        assert_eq!(base64_decode("!!!"), None);
        assert_eq!(base64_decode("a"), None);
        assert_eq!(base64_decode("a==="), None);
        assert_eq!(base64_decode("aGVsbG8*"), None);
    }

    #[test]
    fn percent_decode_handles_valid_truncated_non_hex_and_utf8() {
        assert_eq!(percent_decode("foo%2Fbar%20baz"), "foo/bar baz");
        assert_eq!(percent_decode("trail%"), "trail%");
        assert_eq!(percent_decode("trail%2"), "trail%2");
        assert_eq!(percent_decode("bad%ZZhex%2G%G2"), "bad%ZZhex%2G%G2");
        assert_eq!(percent_decode("%E4%B8%AD"), "中");
        assert_eq!(percent_decode("x%FFy"), "x\u{FFFD}y");
    }

    #[test]
    fn find_subslice_handles_empty_long_and_positional_matches() {
        assert_eq!(find_subslice(b"", b""), None);
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"abcdef", b"ab"), Some(0));
        assert_eq!(find_subslice(b"abcdef", b"cd"), Some(2));
        assert_eq!(find_subslice(b"abcdef", b"ef"), Some(4));
        assert_eq!(find_subslice(b"ababab", b"ab"), Some(0));
        assert_eq!(find_subslice(b"abcdef", b"xz"), None);
    }

    #[test]
    fn short_oid_handles_short_exact_sha_and_multibyte_utf8() {
        assert_eq!(short_oid(""), "");
        assert_eq!(short_oid("abc123"), "abc123");
        assert_eq!(short_oid("0123456789ab"), "0123456789ab");
        assert_eq!(
            short_oid("0123456789abcdef0123456789abcdef01234567"),
            "0123456789ab"
        );
        // 15 multi-byte UTF-8 scalar values (Japanese hiragana, 3 bytes each).
        let utf8_15 = "あいうえおかきくけこさしすせそ";
        assert_eq!(utf8_15.chars().count(), 15);
        assert_eq!(short_oid(utf8_15), "あいうえおかきくけこさし");
        assert_eq!(short_oid(utf8_15).chars().count(), 12);
    }
}
