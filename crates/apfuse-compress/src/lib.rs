// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Decompressors for the formats APFS stores file contents in.
//!
//! A compressed file keeps nothing in its data stream: the bytes are in the
//! `com.apple.decmpfs` attribute, or in a resource fork beside it, in one of a
//! handful of codecs. Only decompression is here — nothing writes these.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
extern crate alloc;

mod decoder;
pub use decoder::*;

#[cfg(test)]
mod lzvn_testdata;
#[cfg(test)]
mod testdata;
