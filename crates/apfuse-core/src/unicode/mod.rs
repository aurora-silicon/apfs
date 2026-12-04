// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Canonical caseless form, as APFS computes it for directory entry names.
//!
//! macOS hashes a name after normalising it to NFD, applying full Unicode case
//! folding, and normalising to NFD again. The second pass matters: folding can
//! turn a combining mark into a starter (U+0345 becomes U+03B9), which changes
//! where combining runs begin.
//!
//! Everything here works code point at a time and streams into a sink, so no
//! allocation is needed and long combining runs have the same ordering as short ones.

mod tables;

pub use tables::UNICODE_VERSION;

const SBASE: u32 = 0xAC00;
const LBASE: u32 = 0x1100;
const VBASE: u32 = 0x1161;
const TBASE: u32 = 0x11A7;
const VCOUNT: u32 = 21;
const TCOUNT: u32 = 28;
const NCOUNT: u32 = VCOUNT * TCOUNT;
const SCOUNT: u32 = 19 * NCOUNT;

/// Largest expansion of a single code point under canonical decomposition.
const DECOMP_MAX: usize = 4;
/// Largest expansion of a single code point under full case folding.
const FOLD_MAX: usize = 3;

#[inline]
fn lookup(keys: &[u32], cp: u32) -> Option<usize> {
    keys.binary_search(&cp).ok()
}

/// Canonical combining class.
#[inline]
pub fn ccc(cp: u32) -> u8 {
    // Everything below the first combining mark is a starter, which covers all
    // of ASCII and Latin-1 without touching the table.
    if cp < 0x300 {
        return 0;
    }
    match lookup(&tables::CCC_KEYS, cp) {
        Some(i) => tables::CCC_VALS[i],
        None => 0,
    }
}

/// Validate a new hashed component against the Unicode profile used for name
/// keys. Existing names can still be hashed and compared through `name_hash`
/// and `canonical_eq`, including records created under another profile.
pub(crate) fn valid_new_text(text: &str) -> bool {
    // The native reorder buffer holds the starter (when present) and marks.
    let mut run = 0;
    for ch in text.chars() {
        let cp = ch as u32;
        if cp < 0x80 {
            run = 1;
            continue;
        }
        if tables::UNASSIGNED_BOUNDARIES.partition_point(|&start| start <= cp) % 2 != 0 {
            return false;
        }
        let mut expanded = [0; DECOMP_MAX];
        let n = decompose(cp, &mut expanded);
        for &part in &expanded[..n] {
            run = if ccc(part) == 0 { 1 } else { run + 1 };
            if run > 32 {
                return false;
            }
        }
    }
    true
}

/// Full recursive canonical decomposition of one code point.
///
/// Returns the number of code points written to `out`.
#[inline]
pub fn decompose(cp: u32, out: &mut [u32; DECOMP_MAX]) -> usize {
    if cp.wrapping_sub(SBASE) < SCOUNT {
        // Hangul syllables decompose arithmetically.
        let s = cp - SBASE;
        let t = s % TCOUNT;
        out[0] = LBASE + s / NCOUNT;
        out[1] = VBASE + (s % NCOUNT) / TCOUNT;
        if t == 0 {
            return 2;
        }
        out[2] = TBASE + t;
        return 3;
    }
    if cp < 0xC0 {
        out[0] = cp;
        return 1;
    }
    match lookup(&tables::DECOMP_KEYS, cp) {
        Some(i) => {
            let start = tables::DECOMP_IDX[i] as usize;
            let end = tables::DECOMP_IDX[i + 1] as usize;
            let n = (end - start).min(DECOMP_MAX);
            out[..n].copy_from_slice(&tables::DECOMP_DATA[start..start + n]);
            n
        }
        None => {
            out[0] = cp;
            1
        }
    }
}

/// Full case folding of one code point.
#[inline]
pub fn casefold(cp: u32, out: &mut [u32; FOLD_MAX]) -> usize {
    if cp < 0x80 {
        out[0] = if cp.wrapping_sub(b'A' as u32) < 26 {
            cp + 32
        } else {
            cp
        };
        return 1;
    }
    match lookup(&tables::FOLD_KEYS, cp) {
        Some(i) => {
            let start = tables::FOLD_IDX[i] as usize;
            let end = tables::FOLD_IDX[i + 1] as usize;
            let n = (end - start).min(FOLD_MAX);
            out[..n].copy_from_slice(&tables::FOLD_DATA[start..start + n]);
            n
        }
        None => {
            out[0] = cp;
            1
        }
    }
}

/// Canonical ordering without reserving a filename-sized stack buffer. Most
/// runs arrive in order. An unordered run replays its source once per distinct
/// combining class, which preserves the order of marks within a class.
#[derive(Clone)]
struct Ordered<I> {
    input: I,
    start: Option<I>,
    count: usize,
    left: usize,
    class: u8,
    next_class: Option<u8>,
}

impl<I: Iterator<Item = u32> + Clone> Ordered<I> {
    fn new(input: I) -> Self {
        Self {
            input,
            start: None,
            count: 0,
            left: 0,
            class: 0,
            next_class: None,
        }
    }

    fn next_mark(&mut self) -> Option<u32> {
        loop {
            if self.left == 0 {
                let Some(next) = self.next_class.take() else {
                    self.start = None;
                    return None;
                };
                self.input = self.start.as_ref()?.clone();
                self.left = self.count;
                self.class = next;
            }
            let cp = self.input.next()?;
            self.left -= 1;
            let class = ccc(cp);
            if class == self.class {
                return Some(cp);
            }
            if class > self.class {
                self.next_class = Some(self.next_class.map_or(class, |n| n.min(class)));
            }
        }
    }
}

impl<I: Iterator<Item = u32> + Clone> Iterator for Ordered<I> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.start.is_some() {
            if let Some(cp) = self.next_mark() {
                return Some(cp);
            }
        } else if self.left != 0 {
            self.left -= 1;
            return self.input.next();
        }
        let start = self.input.clone();
        let cp = self.input.next()?;
        let mut prev = ccc(cp);
        if prev == 0 {
            return Some(cp);
        }
        let mut min = prev;
        let mut count = 1;
        let mut ordered = true;
        for mark in self.input.clone() {
            let k = ccc(mark);
            if k == 0 {
                break;
            }
            ordered &= k >= prev;
            min = min.min(k);
            prev = k;
            count += 1;
        }
        if ordered {
            self.left = count - 1;
            return Some(cp);
        }
        self.input = start.clone();
        self.start = Some(start);
        self.count = count;
        self.left = count;
        self.class = min;
        self.next_mark()
    }
}

/// A forward-only expansion cursor. Its checkpoint is one short array and the
/// source cursor. In particular the second NFD pass never copies a second
/// back-to-front iterator for every level of the normalization pipeline.
#[derive(Clone)]
struct Expanded<I, F, const N: usize> {
    input: I,
    expand: F,
    buf: [u32; N],
    pos: u8,
    end: u8,
}

impl<I: Iterator<Item = u32>, F: Fn(u32, &mut [u32; N]) -> usize, const N: usize>
    Expanded<I, F, N>
{
    fn new(input: I, expand: F) -> Self {
        Self {
            input,
            expand,
            buf: [0; N],
            pos: 0,
            end: 0,
        }
    }
}

impl<I: Iterator<Item = u32>, F: Fn(u32, &mut [u32; N]) -> usize, const N: usize> Iterator
    for Expanded<I, F, N>
{
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.pos == self.end {
            self.end = (self.expand)(self.input.next()?, &mut self.buf) as u8;
            self.pos = 0;
        }
        let cp = self.buf[self.pos as usize];
        self.pos += 1;
        Some(cp)
    }
}

fn nfd(name: &str) -> impl Iterator<Item = u32> + Clone + '_ {
    Ordered::new(Expanded::new(name.chars().map(u32::from), decompose))
}

fn caseless(name: &str) -> impl Iterator<Item = u32> + '_ {
    Ordered::new(Expanded::new(Expanded::new(nfd(name), casefold), decompose))
}

/// Stream a name's canonical code points. Case-sensitive hashed volumes only
/// decompose and reorder; folding volumes use NFD, full case fold, then NFD.
pub fn canonical(name: &[u8], fold: bool, sink: impl FnMut(u32)) -> bool {
    let Ok(name) = core::str::from_utf8(name) else {
        return false;
    };
    if fold {
        caseless(name).for_each(sink)
    } else {
        nfd(name).for_each(sink)
    }
    true
}

/// Directory entry name hash: the 22-bit field APFS packs beside the name
/// length in a hashed key.
pub fn name_hash(name: &[u8], fold: bool) -> Option<u32> {
    // Names are overwhelmingly ASCII, where normalisation is the identity and
    // folding is a bit flip; skip the tables entirely for those.
    if name.iter().all(|&b| b < 0x80) {
        let mut crc = crate::crc32c::INIT;
        for &b in name {
            let c = if fold && b.is_ascii_uppercase() {
                b + 32
            } else {
                b
            };
            crc = crate::crc32c::update_u32(crc, c as u32);
        }
        return Some(crc & 0x003F_FFFF);
    }

    let mut crc = crate::crc32c::INIT;
    if !canonical(name, fold, |cp| {
        crc = crate::crc32c::update_u32(crc, cp);
    }) {
        return None;
    }
    Some(crc & 0x003F_FFFF)
}

pub const J_DREC_LEN_MASK: u32 = 0x0000_03FF;
pub const J_DREC_HASH_SHIFT: u32 = 10;

/// The packed `name_len_and_hash` word for a hashed directory entry key.
#[inline]
pub fn drec_key_word(name: &[u8], fold: bool) -> Option<u32> {
    let hash = name_hash(name, fold)?;
    let len = u32::try_from(name.len() + 1).ok()?;
    if len > J_DREC_LEN_MASK {
        return None;
    }
    Some((hash << J_DREC_HASH_SHIFT) | len)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    fn cps(name: &str, fold: bool) -> std::vec::Vec<u32> {
        let mut v = std::vec::Vec::new();
        assert!(canonical(name.as_bytes(), fold, |cp| v.push(cp)));
        v
    }

    #[test]
    fn ascii_fast_path_matches_general_path() {
        for name in ["file.txt", "UPPER", "MiXeD", "", "a", "zzzzzzzzzzzzzzzz"] {
            let fast = name_hash(name.as_bytes(), true).unwrap();
            let mut crc = crate::crc32c::INIT;
            canonical(name.as_bytes(), true, |cp| {
                crc = crate::crc32c::update_u32(crc, cp)
            });
            assert_eq!(fast, crc & 0x003F_FFFF, "{name}");
        }
    }

    #[test]
    fn folds_and_decomposes() {
        // Sharp s folds to "ss"; the angstrom sign decomposes to A + ring.
        assert_eq!(cps("ß", true), [0x73, 0x73]);
        assert_eq!(cps("\u{212B}", false), [0x41, 0x30A]);
        // Composed and decomposed forms collapse to the same key.
        assert_eq!(cps("é", true), cps("e\u{301}", true));
        // Folding a combining mark into a starter reopens the run.
        assert_eq!(cps("a\u{345}\u{301}", true), [0x61, 0x301, 0x3B9]);
    }

    #[test]
    fn leading_combining_marks_are_ordered() {
        // A name may open with a mark; those still sort by combining class.
        assert_eq!(cps("\u{301}\u{327}", false), [0x327, 0x301]);
        assert_eq!(cps("\u{327}\u{301}", false), [0x327, 0x301]);
    }

    #[test]
    fn combining_marks_across_a_long_run() {
        let a = std::format!("a{}\u{327}", "\u{301}".repeat(100));
        let b = std::format!("a\u{327}{}", "\u{301}".repeat(100));
        for fold in [false, true] {
            assert!(canonical_eq(a.as_bytes(), b.as_bytes(), fold));
            assert_eq!(name_hash(a.as_bytes(), fold), name_hash(b.as_bytes(), fold));
            assert_eq!(cps(&a, fold)[1], 0x327);
        }
        assert!(!canonical_eq(b"Name", b"name", false));
        assert!(canonical_eq(b"Name", b"name", true));
    }

    #[test]
    fn rejects_malformed_utf8() {
        for bad in [
            &[0xC1u8, 0xA1][..],           // overlong "a"
            &[0xE0, 0x80, 0xA1][..],       // overlong
            &[0xED, 0xA0, 0x80][..],       // surrogate
            &[0xF7, 0xBF, 0xBF, 0xBF][..], // beyond U+10FFFF
            &[0xC2][..],                   // truncated
            &[0xE2, 0x28, 0xA1][..],       // bad continuation
        ] {
            assert!(name_hash(bad, true).is_none(), "{bad:02x?}");
            assert!(!canonical_eq(bad, b"a", true), "{bad:02x?}");
        }
    }

    #[test]
    fn hangul_decomposes_arithmetically() {
        assert_eq!(cps("\u{AC00}", false), [0x1100, 0x1161]);
        assert_eq!(cps("\u{D7A3}", false), [0x1112, 0x1175, 0x11C2]);
    }
}

/// Scratch capacity historically exposed for callers of `canonical_into`.
/// Hashing and equality stream arbitrary-length combining runs.
pub const CANON_MAX: usize = 512;

/// Write a name's canonical caseless code points into `out`.
///
/// Returns the number written, or `None` if the name is malformed or longer
/// than `out`.
pub fn canonical_into(name: &[u8], fold: bool, out: &mut [u32]) -> Option<usize> {
    let mut n = 0usize;
    let mut overflow = false;
    let ok = canonical(name, fold, |cp| {
        if n < out.len() {
            out[n] = cp;
            n += 1;
        } else {
            overflow = true;
        }
    });
    (ok && !overflow).then_some(n)
}

/// Compare two names the way APFS considers them equal.
///
/// Identical bytes are equal without touching the tables, which is the case
/// for every lookup that is not a case or normalisation variant.
pub fn canonical_eq(a: &[u8], b: &[u8], fold: bool) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return if fold {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        };
    }
    let (Ok(a), Ok(b)) = (core::str::from_utf8(a), core::str::from_utf8(b)) else {
        return false;
    };
    a == b
        || if fold {
            caseless(a).eq(caseless(b))
        } else {
            nfd(a).eq(nfd(b))
        }
}
