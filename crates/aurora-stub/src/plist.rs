// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! XML property lists: the subset Apple's manifests and version files use;
//! binary ones (`bplist00`) are read too.
//!
//! The writer produces exactly what Python's `plistlib.dump` does (sorted keys,
//! tab indentation, base64 wrapped to the indent), which is how the Asahi
//! installer wrote the stub's reduced `BuildManifest.plist`; restaging the same
//! release then reproduces it byte for byte.

use crate::Error;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    String(String),
    Integer(i128),
    /// Kept as written; nothing here does arithmetic on one.
    Real(String),
    Bool(bool),
    Data(Vec<u8>),
    Date(String),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        match self {
            Value::Dict(entries) => entries.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Value::Data(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Integer(n) => Some(*n),
            _ => None,
        }
    }

    /// Follow a path of dictionary keys to a string.
    pub fn string_at(&self, path: &[&str]) -> Option<&str> {
        path.iter().try_fold(self, |v, key| v.get(key))?.as_str()
    }
}

fn bad(what: &'static str) -> Error {
    Error::Plist(what)
}

pub fn parse(text: &[u8]) -> Result<Value, Error> {
    let text = core::str::from_utf8(text).map_err(|_| bad("not UTF-8"))?;
    let mut p = Parser {
        rest: text,
        depth: 0,
    };
    p.skip_prolog()?;
    let open = p.tag()?;
    if !matches!(open, Tag::Open(ref name) if name == "plist") {
        return Err(bad("missing <plist>"));
    }
    let value = p.value()?;
    match p.tag()? {
        Tag::Close(name) if name == "plist" => {}
        _ => return Err(bad("missing </plist>")),
    }
    p.skip_space_and_comments()?;
    if !p.rest.is_empty() {
        return Err(bad("content after </plist>"));
    }
    Ok(value)
}

enum Tag {
    Open(String),
    Close(String),
    Empty(String),
}

const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
}

impl Parser<'_> {
    fn skip_space_and_comments(&mut self) -> Result<(), Error> {
        loop {
            self.rest = self.rest.trim_start();
            if let Some(after) = self.rest.strip_prefix("<!--") {
                let end = after
                    .find("-->")
                    .ok_or_else(|| bad("unterminated comment"))?;
                self.rest = &after[end + 3..];
            } else {
                return Ok(());
            }
        }
    }

    fn skip_prolog(&mut self) -> Result<(), Error> {
        loop {
            self.skip_space_and_comments()?;
            let close = if self.rest.starts_with("<?") {
                "?>"
            } else if self.rest.starts_with("<!") {
                ">"
            } else {
                return Ok(());
            };
            let end = self
                .rest
                .find(close)
                .ok_or_else(|| bad("unterminated prolog"))?;
            self.rest = &self.rest[end + close.len()..];
        }
    }

    fn tag(&mut self) -> Result<Tag, Error> {
        self.skip_space_and_comments()?;
        let body = self
            .rest
            .strip_prefix('<')
            .ok_or_else(|| bad("expected a tag"))?;
        let end = body.find('>').ok_or_else(|| bad("unterminated tag"))?;
        let inner = &body[..end];
        self.rest = &body[end + 1..];
        let name = |s: &str| s.split_whitespace().next().unwrap_or_default().to_string();
        Ok(if let Some(closing) = inner.strip_prefix('/') {
            Tag::Close(name(closing))
        } else if let Some(empty) = inner.strip_suffix('/') {
            Tag::Empty(name(empty))
        } else {
            Tag::Open(name(inner))
        })
    }

    /// Character data up to the closing tag `name`.
    fn text(&mut self, name: &str) -> Result<String, Error> {
        let end = self
            .rest
            .find('<')
            .ok_or_else(|| bad("unterminated element"))?;
        let raw = &self.rest[..end];
        self.rest = &self.rest[end..];
        match self.tag()? {
            Tag::Close(closing) if closing == name => unescape(raw),
            _ => Err(bad("mismatched closing tag")),
        }
    }

    fn value(&mut self) -> Result<Value, Error> {
        match self.tag()? {
            Tag::Empty(name) => match name.as_str() {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                "dict" => Ok(Value::Dict(Vec::new())),
                "array" => Ok(Value::Array(Vec::new())),
                "string" => Ok(Value::String(String::new())),
                "data" => Ok(Value::Data(Vec::new())),
                _ => Err(bad("unknown empty element")),
            },
            Tag::Open(name) => match name.as_str() {
                "dict" => self.dict(),
                "array" => self.array(),
                "string" => self.text("string").map(Value::String),
                "integer" => {
                    let text = self.text("integer")?;
                    let text = text.trim();
                    let n = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                        Some(hex) => i128::from_str_radix(hex, 16),
                        None => text.parse(),
                    };
                    n.map(Value::Integer).map_err(|_| bad("bad integer"))
                }
                "real" => self.text("real").map(|t| Value::Real(t.trim().to_string())),
                "date" => self.text("date").map(|t| Value::Date(t.trim().to_string())),
                "data" => {
                    let text = self.text("data")?;
                    base64_decode(&text).map(Value::Data)
                }
                "true" | "false" => {
                    let b = name == "true";
                    match self.tag()? {
                        Tag::Close(c) if c == name => Ok(Value::Bool(b)),
                        _ => Err(bad("bad boolean")),
                    }
                }
                _ => Err(bad("unknown element")),
            },
            Tag::Close(_) => Err(bad("unexpected closing tag")),
        }
    }

    fn dict(&mut self) -> Result<Value, Error> {
        if self.depth >= MAX_DEPTH {
            return Err(bad("plist nesting too deep"));
        }
        self.depth += 1;
        let mut entries = Vec::new();
        let res = loop {
            match self.tag()? {
                Tag::Close(name) if name == "dict" => break Ok(Value::Dict(entries)),
                Tag::Open(name) if name == "key" => {
                    let key = self.text("key")?;
                    entries.push((key, self.value()?));
                }
                Tag::Empty(name) if name == "key" => entries.push((String::new(), self.value()?)),
                _ => break Err(bad("expected <key>")),
            }
        };
        self.depth -= 1;
        res
    }

    fn array(&mut self) -> Result<Value, Error> {
        if self.depth >= MAX_DEPTH {
            return Err(bad("plist nesting too deep"));
        }
        self.depth += 1;
        let mut items = Vec::new();
        let res = loop {
            self.skip_space_and_comments()?;
            if self.rest.starts_with("</") {
                break match self.tag()? {
                    Tag::Close(name) if name == "array" => Ok(Value::Array(items)),
                    _ => Err(bad("mismatched </array>")),
                };
            }
            items.push(self.value()?);
        };
        self.depth -= 1;
        res
    }
}

fn unescape(raw: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let end = after.find(';').ok_or_else(|| bad("unterminated entity"))?;
        let entity = &after[..end];
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
                    .ok_or_else(|| bad("unknown entity"))?
            }
        };
        out.push(c);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            break;
        }
        let v = BASE64
            .iter()
            .position(|&b| b == c)
            .ok_or_else(|| bad("bad base64"))?;
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn to_xml(value: &Value) -> Vec<u8> {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n",
    );
    write_value(&mut out, value, 0);
    out.push_str("</plist>\n");
    out.into_bytes()
}

fn escape(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn line(out: &mut String, depth: usize, text: &str) {
    for _ in 0..depth {
        out.push('\t');
    }
    out.push_str(text);
    out.push('\n');
}

fn write_value(out: &mut String, value: &Value, depth: usize) {
    match value {
        Value::Dict(entries) if entries.is_empty() => line(out, depth, "<dict/>"),
        Value::Dict(entries) => {
            line(out, depth, "<dict>");
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (key, v) in sorted {
                line(out, depth + 1, &format!("<key>{}</key>", escape(key)));
                write_value(out, v, depth + 1);
            }
            line(out, depth, "</dict>");
        }
        Value::Array(items) if items.is_empty() => line(out, depth, "<array/>"),
        Value::Array(items) => {
            line(out, depth, "<array>");
            for v in items {
                write_value(out, v, depth + 1);
            }
            line(out, depth, "</array>");
        }
        Value::String(s) => line(out, depth, &format!("<string>{}</string>", escape(s))),
        Value::Integer(n) => line(out, depth, &format!("<integer>{n}</integer>")),
        Value::Real(r) => line(out, depth, &format!("<real>{r}</real>")),
        Value::Bool(true) => line(out, depth, "<true/>"),
        Value::Bool(false) => line(out, depth, "<false/>"),
        Value::Date(d) => line(out, depth, &format!("<date>{d}</date>")),
        Value::Data(bytes) => {
            // plistlib wraps the base64 to fit 76 columns after the indent,
            // counting a tab as eight, but never to fewer than 16.
            line(out, depth, "<data>");
            let width = 76usize.saturating_sub(8 * depth).max(16);
            for chunk in bytes.chunks(width / 4 * 3) {
                line(out, depth, &base64_encode(chunk));
            }
            line(out, depth, "</data>");
        }
    }
}

/// A property list in either form macOS writes: XML, or binary (`bplist00`).
pub fn parse_any(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.starts_with(b"bplist00") {
        binary::parse(bytes)
    } else {
        parse(bytes)
    }
}

/// Binary property lists (`bplist00`), read only, with every offset and
/// count bounds-checked and nesting limited, so a damaged file is refused.
mod binary {
    use super::{Error, Value, bad};

    const MAX_DEPTH: usize = 32;
    /// What one parse may decode in total: each object visited costs
    /// [`NODE_COST`] plus the bytes it copies. Objects can be shared, so a
    /// small file may name one object many times; the budget bounds the
    /// expansion, not just the input.
    pub(super) const BUDGET: usize = 16 << 20;
    const NODE_COST: usize = 16;

    struct Reader<'a> {
        buf: &'a [u8],
        offsets: Vec<usize>,
        ref_size: usize,
        budget: std::cell::Cell<usize>,
    }

    fn be(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0, |n, &b| (n << 8) | u64::from(b))
    }

    pub fn parse(buf: &[u8]) -> Result<Value, Error> {
        if buf.len() < 8 + 32 {
            return Err(bad("binary plist too short"));
        }
        let t = &buf[buf.len() - 32..];
        let off_size = usize::from(t[6]);
        let ref_size = usize::from(t[7]);
        let count = be(&t[8..16]);
        let top = be(&t[16..24]);
        let table = be(&t[24..32]);
        if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) {
            return Err(bad("binary plist trailer sizes"));
        }
        let end = buf.len() - 32;
        let table_len = count
            .checked_mul(off_size as u64)
            .ok_or_else(|| bad("binary plist offset table"))?;
        if table < 8 || table.checked_add(table_len).is_none_or(|e| e > end as u64) {
            return Err(bad("binary plist offset table"));
        }
        let table = table as usize;
        let mut offsets = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let at = table + i * off_size;
            let o = be(&buf[at..at + off_size]);
            if o < 8 || o >= table as u64 {
                return Err(bad("binary plist object offset"));
            }
            offsets.push(o as usize);
        }
        if top >= count {
            return Err(bad("binary plist top object"));
        }
        let r = Reader {
            buf: &buf[..table],
            offsets,
            ref_size,
            budget: std::cell::Cell::new(BUDGET),
        };
        r.object(top as usize, 0)
    }

    impl Reader<'_> {
        /// Take `n` from the decoding budget before allocating anything.
        fn charge(&self, n: usize) -> Result<(), Error> {
            let left = self.budget.get().checked_sub(n).ok_or_else(|| {
                bad("binary plist expands past its decoding budget (shared objects repeated)")
            })?;
            self.budget.set(left);
            Ok(())
        }

        fn bytes(&self, at: usize, len: usize) -> Result<&[u8], Error> {
            at.checked_add(len)
                .and_then(|e| self.buf.get(at..e))
                .ok_or_else(|| bad("binary plist object runs past its table"))
        }

        /// The length in a marker's low nibble, or the integer after it.
        fn count(&self, at: usize, info: u8) -> Result<(usize, usize), Error> {
            if info != 0x0F {
                return Ok((usize::from(info), at + 1));
            }
            let m = self.bytes(at + 1, 1)?[0];
            if m >> 4 != 0x1 || m & 0x0F > 3 {
                return Err(bad("binary plist length"));
            }
            let n = 1usize << (m & 0x0F);
            let v = be(self.bytes(at + 2, n)?);
            let v = usize::try_from(v).map_err(|_| bad("binary plist length"))?;
            if v > self.buf.len() {
                return Err(bad("binary plist length"));
            }
            Ok((v, at + 2 + n))
        }

        fn refs(&self, at: usize, n: usize) -> Result<Vec<usize>, Error> {
            let raw = self.bytes(at, n.checked_mul(self.ref_size).ok_or_else(|| bad("binary plist refs"))?)?;
            Ok(raw.chunks(self.ref_size).map(|c| be(c) as usize).collect())
        }

        fn object(&self, index: usize, depth: usize) -> Result<Value, Error> {
            if depth > MAX_DEPTH {
                return Err(bad("binary plist nests too deeply"));
            }
            let at = *self
                .offsets
                .get(index)
                .ok_or_else(|| bad("binary plist object reference"))?;
            self.charge(NODE_COST)?;
            let marker = self.bytes(at, 1)?[0];
            let info = marker & 0x0F;
            match marker >> 4 {
                0x0 => match marker {
                    0x08 => Ok(Value::Bool(false)),
                    0x09 => Ok(Value::Bool(true)),
                    _ => Err(bad("binary plist null or fill")),
                },
                0x1 if info <= 4 => {
                    let n = 1usize << info;
                    let b = self.bytes(at + 1, n)?;
                    let v = match n {
                        8 => i128::from(i64::from_be_bytes(b.try_into().unwrap())),
                        16 => i128::from_be_bytes(b.try_into().unwrap()),
                        _ => i128::from(be(b)),
                    };
                    Ok(Value::Integer(v))
                }
                0x2 if info == 2 || info == 3 => {
                    let b = self.bytes(at + 1, 1 << info)?;
                    let v = if info == 2 {
                        f64::from(f32::from_be_bytes(b.try_into().unwrap()))
                    } else {
                        f64::from_be_bytes(b.try_into().unwrap())
                    };
                    Ok(Value::Real(v.to_string()))
                }
                0x3 if marker == 0x33 => {
                    let b = self.bytes(at + 1, 8)?;
                    Ok(Value::Date(f64::from_be_bytes(b.try_into().unwrap()).to_string()))
                }
                0x4 => {
                    let (n, start) = self.count(at, info)?;
                    self.charge(n)?;
                    Ok(Value::Data(self.bytes(start, n)?.to_vec()))
                }
                0x5 => {
                    let (n, start) = self.count(at, info)?;
                    self.charge(n)?;
                    let b = self.bytes(start, n)?;
                    if !b.is_ascii() {
                        return Err(bad("binary plist ASCII string"));
                    }
                    Ok(Value::String(String::from_utf8(b.to_vec()).unwrap()))
                }
                0x6 => {
                    let (n, start) = self.count(at, info)?;
                    let len = n.checked_mul(2).ok_or_else(|| bad("binary plist string"))?;
                    self.charge(len)?;
                    let b = self.bytes(start, len)?;
                    let units: Vec<u16> = b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                    String::from_utf16(&units)
                        .map(Value::String)
                        .map_err(|_| bad("binary plist UTF-16 string"))
                }
                0xA => {
                    let (n, start) = self.count(at, info)?;
                    self.charge(n.saturating_mul(NODE_COST))?;
                    self.refs(start, n)?
                        .into_iter()
                        .map(|r| self.object(r, depth + 1))
                        .collect::<Result<Vec<_>, _>>()
                        .map(Value::Array)
                }
                0xD => {
                    let (n, start) = self.count(at, info)?;
                    self.charge(n.saturating_mul(2 * NODE_COST))?;
                    let keys = self.refs(start, n)?;
                    let values = self.refs(start + n * self.ref_size, n)?;
                    let mut entries = Vec::with_capacity(n);
                    for (k, v) in keys.into_iter().zip(values) {
                        let Value::String(key) = self.object(k, depth + 1)? else {
                            return Err(bad("binary plist dictionary key"));
                        };
                        entries.push((key, self.object(v, depth + 1)?));
                    }
                    Ok(Value::Dict(entries))
                }
                _ => Err(bad("binary plist object type")),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A binary plist whose top object is `levels` nested arrays of 8
    /// references to the level below, ending in one `leaf`-byte data object:
    /// it names 8^levels copies of the data in about `leaf` bytes.
    pub(crate) fn shared_refs_bplist(levels: usize, leaf: usize) -> Vec<u8> {
        let mut out = b"bplist00".to_vec();
        let mut offsets = vec![out.len()];
        out.push(0x4F);
        out.push(0x12);
        out.extend_from_slice(&(leaf as u32).to_be_bytes());
        out.extend(std::iter::repeat_n(0xAA, leaf));
        for level in 1..=levels {
            offsets.push(out.len());
            out.push(0xA8);
            out.extend(std::iter::repeat_n((level - 1) as u8, 8));
        }
        let table = out.len();
        for o in &offsets {
            out.extend_from_slice(&(*o as u32).to_be_bytes());
        }
        out.extend_from_slice(&[0; 6]);
        out.push(4); // offset size
        out.push(1); // ref size
        out.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
        out.extend_from_slice(&(levels as u64).to_be_bytes());
        out.extend_from_slice(&(table as u64).to_be_bytes());
        out
    }

    #[test]
    fn binary_shared_references_are_bounded() {
        // Shallow sharing decodes as usual.
        let small = shared_refs_bplist(1, 16);
        let Value::Array(items) = parse_any(&small).unwrap() else { panic!("array") };
        assert_eq!(items.len(), 8);
        // 8^5 x 64 KiB = 2 GiB named from a ~65 KiB file: refused, not decoded.
        let bomb = shared_refs_bplist(5, 65536);
        assert!(bomb.len() < 70_000);
        let e = parse_any(&bomb).expect_err("refused");
        assert!(e.to_string().contains("decoding budget"), "{e}");
        // Many tiny shared nodes are charged too.
        let wide = shared_refs_bplist(8, 1);
        assert!(parse_any(&wide).expect_err("refused").to_string().contains("decoding budget"));
    }

    const SAMPLE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>Array</key>\n\
\t<array>\n\
\t\t<integer>-3</integer>\n\
\t\t<true/>\n\
\t\t<false/>\n\
\t\t<dict/>\n\
\t\t<array/>\n\
\t</array>\n\
\t<key>Data</key>\n\
\t<data>\n\
\tAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy\n\
\tMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2Rl\n\
\tZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=\n\
\t</data>\n\
\t<key>Empty</key>\n\
\t<string></string>\n\
\t<key>Name</key>\n\
\t<string>a &amp; b &lt;c&gt;</string>\n\
</dict>\n\
</plist>\n";

    #[test]
    fn writes_what_plistlib_writes() {
        let value = parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(value.string_at(&["Name"]), Some("a & b <c>"));
        let data: Vec<u8> = (0..128).collect();
        assert_eq!(value.get("Data").and_then(Value::as_data), Some(&data[..]));
        assert_eq!(String::from_utf8(to_xml(&value)).unwrap(), SAMPLE);
    }

    #[test]
    fn reads_apple_spellings() {
        let text = b"<?xml version=\"1.0\"?>\n<!-- c -->\n<plist version=\"1.0\"><dict>\
            <key>a</key><integer>0x10</integer><key>b</key><string/>\
            <key>c</key><real>1.5</real><key>d</key><date>2023-07-01T00:00:00Z</date>\
            <key>e</key><string>&#x41;&#66;</string></dict></plist>";
        let v = parse(text).unwrap();
        assert_eq!(v.get("a"), Some(&Value::Integer(16)));
        assert_eq!(v.get("b"), Some(&Value::String(String::new())));
        assert_eq!(v.get("c"), Some(&Value::Real("1.5".into())));
        assert_eq!(v.string_at(&["e"]), Some("AB"));
    }

    #[test]
    fn refuses_malformed_input() {
        for text in [
            &b"<plist><dict><key>a</key></dict></plist>"[..],
            b"<plist><string>x</strin></plist>",
            b"<plist><data>@@</data></plist>",
            b"<plist><string>x</string></plist><junk/>",
        ] {
            assert!(parse(text).is_err(), "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn refuses_excessively_nested_plists_without_stack_overflow() {
        let mut deep = String::from("<plist>");
        for _ in 0..(MAX_DEPTH + 16) {
            deep.push_str("<array>");
        }
        for _ in 0..(MAX_DEPTH + 16) {
            deep.push_str("</array>");
        }
        deep.push_str("</plist>");
        assert!(matches!(parse(deep.as_bytes()), Err(Error::Plist(_))));
    }
}
