// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Codecs for the formats APFS stores compressed file contents in.
//!
//! A compressed file keeps nothing in its data stream: the bytes are in the
//! `com.apple.decmpfs` attribute, or in a resource fork beside it, in one of a
//! handful of codecs. Decompression supports all standard APFS codecs; LZVN
//! compression is provided for creating `decmpfs` type 7 and type 8 files.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
extern crate alloc;

mod decoder;
pub use decoder::*;

#[cfg(test)]
mod lzvn_testdata;
#[cfg(test)]
mod testdata;
