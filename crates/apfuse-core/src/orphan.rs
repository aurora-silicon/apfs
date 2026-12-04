// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Last-link removal in the APFS private directory. A parked inode keeps its
//! former parent and name, has zero public links, and is excluded from the
//! volume's object counts. Reaping must never subtract those counts again.

pub const PRIVATE_DIR: u64 = 3;
pub const MAX_NAME: usize = 22; // 0x, fifteen hexadecimal digits, -dead
const MAX_ID: u64 = (1 << 60) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Orphan {
    id: u64,
    kind: u16,
}

impl Orphan {
    pub fn id(self) -> u64 {
        self.id
    }
    pub fn kind(self) -> u16 {
        self.kind
    }

    pub fn new(id: u64, kind: u16) -> Option<Self> {
        ((16..=MAX_ID).contains(&id) && matches!(kind, 1 | 2 | 4 | 6 | 8 | 10 | 12))
            .then_some(Self { id, kind })
    }

    pub fn name<'a>(&self, buf: &'a mut [u8; MAX_NAME]) -> &'a [u8] {
        let digits = ((64 - self.id.leading_zeros()) as usize).div_ceil(4);
        buf[..2].copy_from_slice(b"0x");
        for i in 0..digits {
            let n = ((self.id >> (4 * (digits - i - 1))) & 15) as usize;
            buf[2 + i] = b"0123456789abcdef"[n];
        }
        buf[2 + digits..7 + digits].copy_from_slice(b"-dead");
        &buf[..7 + digits]
    }

    /// A private name outside the orphan convention belongs to its owner.
    /// A name claiming this convention must agree with its own drec target.
    pub fn classify(name: &[u8], id: u64, kind: u16) -> Result<Option<Self>, InvalidMarker> {
        if !name.starts_with(b"0x") || !name.ends_with(b"-dead") {
            return Ok(None);
        }
        let orphan = Self::new(id, kind).ok_or(InvalidMarker)?;
        if name != orphan.name(&mut [0; MAX_NAME]) {
            return Err(InvalidMarker);
        }
        Ok(Some(orphan))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidMarker;

/// All calls for one operation use the same exclusive transaction. A backend
/// failure after an edit must abort publication of that incomplete change.
pub trait PrivateDirectory {
    type Error;
    fn invalid(&self) -> Self::Error;
    fn marker(&mut self, orphan: Orphan, name: &[u8]) -> Result<bool, Self::Error>;
    fn inode(&mut self, id: u64) -> Result<(u16, u32), Self::Error>;
    fn zero_links(&mut self, id: u64) -> Result<(), Self::Error>;
    fn edit_marker(&mut self, orphan: Orphan, name: &[u8], add: bool) -> Result<(), Self::Error>;
    fn remove_inode(&mut self, id: u64) -> Result<(), Self::Error>;
    fn count_children(&mut self, change: i32) -> Result<(), Self::Error>;
}

pub fn park<T: PrivateDirectory>(tree: &mut T, orphan: Orphan) -> Result<(), T::Error> {
    let mut buf = [0; MAX_NAME];
    let name = orphan.name(&mut buf);
    let (kind, count) = tree.inode(orphan.id)?;
    if kind != orphan.kind || count != u32::from(kind != 4) || tree.marker(orphan, name)? {
        return Err(tree.invalid());
    }
    if kind != 4 {
        tree.zero_links(orphan.id)?;
    }
    tree.edit_marker(orphan, name, true)?;
    tree.count_children(1)
}

/// `checked_namespace` permits legacy one-link markers only after recovery
/// checked every directory and sibling reference in the same exclusive mount.
pub fn reap<T: PrivateDirectory>(
    tree: &mut T,
    orphan: Orphan,
    checked_namespace: bool,
) -> Result<bool, T::Error> {
    let mut buf = [0; MAX_NAME];
    let name = orphan.name(&mut buf);
    if !tree.marker(orphan, name)? {
        return Ok(false);
    }
    let (kind, count) = tree.inode(orphan.id)?;
    if kind != orphan.kind {
        return Err(tree.invalid());
    }
    // Older userspace writers parked the file but left nlink at one. Only
    // repair that case after scanning for surviving directory/sibling links.
    if count != 0 && (kind == 4 || count != 1 || !checked_namespace) {
        return Err(tree.invalid());
    }
    tree.remove_inode(orphan.id)?;
    tree.edit_marker(orphan, name, false)?;
    tree.count_children(-1)?;
    Ok(true)
}

/// Retire only the leading physical claim of a parked, exclusively owned
/// stream. Its remaining extents stay consecutive and end at the original
/// allocation boundary. A checkpoint can resume at the next recorded key.
pub fn retire_prefix(
    extent: &crate::extent::FileExtent,
    previous_end: u64,
    blocks: u64,
    bs: u64,
    device_blocks: u64,
) -> Option<(u64, Option<crate::extent::FileExtent>)> {
    if !bs.is_power_of_two()
        || extent.logical < previous_end
        || (extent.logical | extent.len) & (bs - 1) != 0
        || blocks == 0
    {
        return None;
    }
    let bytes = blocks.checked_mul(bs)?;
    let left = extent.len.checked_sub(bytes)?;
    let end = extent.logical.checked_add(bytes)?;
    if !extent.is_hole() && extent.phys.checked_add(extent.len / bs)? > device_blocks {
        return None;
    }
    let suffix = if left == 0 {
        None
    } else {
        Some(extent.slice(end, left, end, bs)?)
    };
    Some((end, suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retiring_one_claim_keeps_the_suffix_and_its_crypto_tweak() {
        let mut e = crate::extent::FileExtent {
            logical: 4096,
            len: 8192,
            phys: 99,
            crypto: 12,
            flags: 1,
        };
        let (end, suffix) = retire_prefix(&e, 4096, 1, 4096, 101).unwrap();
        let rest = suffix.unwrap();
        assert_eq!(
            (end, rest.logical, rest.phys, rest.crypto),
            (8192, 8192, 100, 13)
        );
        assert_eq!(retire_prefix(&rest, end, 1, 4096, 101), Some((12288, None)));
        assert!(retire_prefix(&e, end, 1, 4096, 101).is_none());
        assert!(retire_prefix(&e, 0, 1, 4096, 100).is_none());
        e.phys = 0;
        assert!(retire_prefix(&e, 0, 3, 4096, 101).is_none());
        assert_eq!(retire_prefix(&e, 0, 2, 4096, 101), Some((12288, None)));
    }

    #[test]
    fn names_bind_the_record_to_one_user_inode() {
        for (id, expected) in [
            (16, &b"0x10-dead"[..]),
            (MAX_ID, &b"0xfffffffffffffff-dead"[..]),
        ] {
            let orphan = Orphan::new(id, 8).unwrap();
            assert_eq!(orphan.name(&mut [0; MAX_NAME]), expected);
            assert_eq!(Orphan::classify(expected, id, 8), Ok(Some(orphan)));
        }
        assert_eq!(Orphan::classify(b"other", 21, 8), Ok(None));
        for (name, id) in [
            (&b"0x10-dead"[..], 17),
            (b"0x2-dead", 2),
            (b"0x010-dead", 16),
        ] {
            assert_eq!(Orphan::classify(name, id, 8), Err(InvalidMarker));
        }
    }
}
