// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Extended fields on inode and directory records.
pub use crate::xfield_read::*;

/// Builds an extended field blob.
///
/// Fields are written in the order given, each payload padded so the next
/// starts eight-byte aligned, which is how macOS lays them out.
#[derive(Debug, Default)]
pub struct XFieldWriter {
    entries: alloc::vec::Vec<(u8, u8, alloc::vec::Vec<u8>)>,
}

impl XFieldWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, ty: u8, flags: u8, data: &[u8]) -> &mut Self {
        self.entries.push((ty, flags, data.to_vec()));
        self
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serialise fields whose types and sizes are known to fit an APFS record.
    /// Use `try_finish` for values supplied by a filesystem or application.
    ///
    /// # Panics
    /// Duplicate types or an unrepresentable record length violate this
    /// convenience method's preconditions.
    pub fn finish(&self) -> alloc::vec::Vec<u8> {
        self.try_finish()
            .expect("extended fields must fit an APFS record")
    }

    /// The fallible entry point for filesystem writers.
    pub fn try_finish(&self) -> Result<alloc::vec::Vec<u8>, FieldError> {
        let fields = self
            .entries
            .iter()
            .map(|(ty, flags, bytes)| (*ty, *flags, bytes.as_slice()));
        let mut out = alloc::vec![0; encoded_size(fields.clone())?];
        encode_into(fields, &mut out)?;
        Ok(out)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_the_reader() {
        let mut w = XFieldWriter::new();
        w.push(ino_ext::NAME, xf_flag::DO_NOT_COPY, b"hello.txt\0");
        w.push(ino_ext::DSTREAM, xf_flag::SYSTEM_FIELD, &[7u8; 40]);
        let blob = w.finish();

        let fields = XFields::parse(&blob).expect("parses");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields.get(ino_ext::NAME), Some(&b"hello.txt\0"[..]));
        assert_eq!(fields.get(ino_ext::DSTREAM), Some(&[7u8; 40][..]));
        // The name is padded to eight bytes before the stream that follows.
        assert_eq!(blob.len(), 4 + 8 + 16 + 40);
    }

    #[test]
    fn no_fields_is_no_blob() {
        assert!(XFieldWriter::new().finish().is_empty());
    }
}
