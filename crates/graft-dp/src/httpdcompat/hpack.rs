//! Minimal RFC 7541 HPACK decoder/encoder for the hand-rolled HTTP/2 handler.
//!
//! Only the subset a Git/curl client emits is implemented: the 61-entry static
//! table, a dynamic FIFO table with size updates, integer coding, and literal
//! strings with canonical Huffman decoding. Responses are encoded as literal
//! headers without indexing using plain (uncompressed) strings, which every
//! HTTP/2 client accepts.

use std::collections::VecDeque;

use super::huffman_table::{HUFFMAN_CODES, HUFFMAN_LENGTHS};

/// One decoded header field (name, value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeaderField {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// RFC 7541 Appendix A static table (indices 1..=61).
static STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// HPACK decoder with a per-connection dynamic table.
pub(crate) struct Decoder {
    /// Newest entry first (RFC index 62 maps to `front()`).
    dynamic: VecDeque<HeaderField>,
    current_size: usize,
    max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder {
            dynamic: VecDeque::new(),
            current_size: 0,
            // RFC 7541 default SETTINGS_HEADER_TABLE_SIZE.
            max_size: 4096,
        }
    }
}

impl Decoder {
    /// Decode one complete header block fragment.
    pub(crate) fn decode(&mut self, block: &[u8]) -> Result<Vec<HeaderField>, String> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < block.len() {
            let first = block[pos];
            if first & 0x80 != 0 {
                let (idx, next) = read_int(block, pos, 7)?;
                pos = next;
                let field = self.lookup(idx)?;
                out.push(field);
            } else if first & 0xc0 == 0x40 {
                let (idx, next) = read_int(block, pos, 6)?;
                pos = next;
                let field = self.read_literal(block, &mut pos, idx)?;
                self.add_dynamic(field.clone());
                out.push(field);
            } else if first & 0xe0 == 0x20 {
                let (size, next) = read_int(block, pos, 5)?;
                pos = next;
                self.set_max_size(size)?;
            } else {
                // Literal without indexing (0x00) or never indexed (0x10).
                let (idx, next) = read_int(block, pos, 4)?;
                pos = next;
                let field = self.read_literal(block, &mut pos, idx)?;
                out.push(field);
            }
        }
        Ok(out)
    }

    fn read_literal(
        &self,
        block: &[u8],
        pos: &mut usize,
        name_index: usize,
    ) -> Result<HeaderField, String> {
        let name = if name_index == 0 {
            read_string(block, pos)?
        } else {
            self.lookup(name_index)?.name
        };
        let value = read_string(block, pos)?;
        Ok(HeaderField { name, value })
    }

    fn lookup(&self, index: usize) -> Result<HeaderField, String> {
        if index == 0 {
            return Err("hpack: invalid index 0".to_string());
        }
        if index <= STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[index - 1];
            return Ok(HeaderField {
                name: n.to_string(),
                value: v.to_string(),
            });
        }
        let dyn_pos = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_pos)
            .cloned()
            .ok_or_else(|| format!("hpack: index {index} out of range"))
    }

    fn add_dynamic(&mut self, field: HeaderField) {
        let entry_size = field_size(&field);
        if entry_size > self.max_size {
            // An entry larger than the table simply evicts everything.
            self.dynamic.clear();
            self.current_size = 0;
            return;
        }
        while self.current_size + entry_size > self.max_size {
            self.evict_oldest();
        }
        self.current_size += entry_size;
        self.dynamic.push_front(field);
    }

    fn evict_oldest(&mut self) {
        if let Some(old) = self.dynamic.pop_back() {
            self.current_size = self.current_size.saturating_sub(field_size(&old));
        }
    }

    fn set_max_size(&mut self, size: usize) -> Result<(), String> {
        if size > self.max_size {
            // A peer may only lower the table size via a size update; raising
            // above our advertised limit is a protocol error. We advertise the
            // default 4096 and therefore reject larger updates.
            return Err(format!("hpack: dynamic table size {size} exceeds limit"));
        }
        self.max_size = size;
        while self.current_size > self.max_size {
            self.evict_oldest();
        }
        Ok(())
    }
}

fn field_size(field: &HeaderField) -> usize {
    // RFC 7541: 32 bytes of per-entry overhead.
    field.name.len() + field.value.len() + 32
}

/// Read an HPACK integer with the given prefix width.
fn read_int(buf: &[u8], pos: usize, prefix_bits: u32) -> Result<(usize, usize), String> {
    if pos >= buf.len() {
        return Err("hpack: truncated integer".to_string());
    }
    let mask = (1u8 << prefix_bits) - 1;
    let mut value = (buf[pos] & mask) as usize;
    let mut p = pos + 1;
    if value < mask as usize {
        return Ok((value, p));
    }
    let mut shift = 0u32;
    loop {
        if p >= buf.len() {
            return Err("hpack: truncated integer continuation".to_string());
        }
        let b = buf[p];
        p += 1;
        value = value
            .checked_add(((b & 0x7f) as usize) << shift)
            .ok_or_else(|| "hpack: integer overflow".to_string())?;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return Err("hpack: integer too large".to_string());
        }
    }
    Ok((value, p))
}

/// Read an HPACK string (length-prefixed, optionally Huffman encoded).
fn read_string(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("hpack: truncated string".to_string());
    }
    let first = buf[*pos];
    let huffman = first & 0x80 != 0;
    let (len, next) = read_int(buf, *pos, 7)?;
    *pos = next;
    if *pos + len > buf.len() {
        return Err("hpack: truncated string bytes".to_string());
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    let decoded = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    String::from_utf8(decoded).map_err(|e| format!("hpack: string is not utf-8: {e}"))
}

/// Decode canonical Huffman data per RFC 7541 Appendix B / 5.2.
fn huffman_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for byte in input {
        for bit_index in (0..8).rev() {
            let bit = (byte >> bit_index) & 1;
            acc = (acc << 1) | u32::from(bit);
            nbits += 1;
            if let Some(sym) = match_symbol(acc, nbits) {
                out.push(sym);
                acc = 0;
                nbits = 0;
            }
        }
    }
    // Trailing bits must be a valid (short) padding prefix of the EOS code:
    // at most 7 bits, all ones.
    if nbits > 7 {
        return Err("hpack: invalid huffman padding".to_string());
    }
    if nbits > 0 && acc != (1u32 << nbits) - 1 {
        return Err("hpack: huffman padding is not all ones".to_string());
    }
    Ok(out)
}

/// Find the symbol whose code has exactly `nbits` bits and matches `acc`.
fn match_symbol(acc: u32, nbits: u32) -> Option<u8> {
    for sym in 0..256u32 {
        if u32::from(HUFFMAN_LENGTHS[sym as usize]) == nbits && HUFFMAN_CODES[sym as usize] == acc {
            return Some(sym as u8);
        }
    }
    None
}

/// Encode a header field as a literal without indexing, plain string values.
pub(crate) fn encode_literal(name: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + value.len() + 4);
    // 0x00 = literal without indexing, name index 0 (new name follows).
    out.push(0x00);
    encode_string(&mut out, name);
    encode_string(&mut out, value);
    out
}

/// Encode an HPACK string without Huffman encoding.
fn encode_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    encode_int(out, bytes.len(), 7);
    out.extend_from_slice(bytes);
}

/// Encode an integer with a prefix of `prefix_bits`.
fn encode_int(out: &mut Vec<u8>, value: usize, prefix_bits: u32) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(value as u8);
        return;
    }
    out.push(max_prefix as u8);
    let mut v = value - max_prefix;
    while v >= 128 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_static_indexed_fields() {
        let mut d = Decoder::default();
        // Index 2 = :method GET, index 5 = :path /index.html.
        let fields = d.decode(&[0x82, 0x85]).unwrap();
        assert_eq!(fields[0].name, ":method");
        assert_eq!(fields[0].value, "GET");
        assert_eq!(fields[1].name, ":path");
        assert_eq!(fields[1].value, "/index.html");
    }

    #[test]
    fn decodes_plain_literal_header() {
        let mut d = Decoder::default();
        // literal without indexing, new name: 0x00, name "host", value.
        let mut block = vec![0x00];
        block.push(b"host".len() as u8);
        block.extend_from_slice(b"host");
        let value = b"127.0.0.1";
        block.push(value.len() as u8);
        block.extend_from_slice(value);
        let fields = d.decode(&block).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "host");
        assert_eq!(fields[0].value, "127.0.0.1");
    }

    #[test]
    fn huffman_roundtrips_common_tokens() {
        // "no-cache" Huffman encoding from RFC examples is not required here;
        // verify the decoder accepts the canonical encoding of "hello".
        let encoded = huffman_encode_test(b"hello");
        let decoded = huffman_decode(&encoded).unwrap();
        assert_eq!(decoded, b"hello");
    }

    fn huffman_encode_test(data: &[u8]) -> Vec<u8> {
        let mut bits: Vec<u8> = Vec::new();
        for &b in data {
            let code = HUFFMAN_CODES[b as usize];
            let len = HUFFMAN_LENGTHS[b as usize] as u32;
            for i in (0..len).rev() {
                bits.push(((code >> i) & 1) as u8);
            }
        }
        while !bits.len().is_multiple_of(8) {
            bits.push(1);
        }
        let mut out = Vec::new();
        for chunk in bits.chunks(8) {
            let mut byte = 0u8;
            for (i, bit) in chunk.iter().enumerate() {
                byte |= bit << (7 - i);
            }
            out.push(byte);
        }
        out
    }

    #[test]
    fn encode_literal_is_decoded_by_fresh_decoder() {
        let block = encode_literal(":status", "200");
        let mut d = Decoder::default();
        let fields = d.decode(&block).unwrap();
        assert_eq!(fields[0].name, ":status");
        assert_eq!(fields[0].value, "200");
    }
}
