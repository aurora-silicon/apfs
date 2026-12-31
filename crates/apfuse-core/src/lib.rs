// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! APFS on-disk format.
//!
//! Structures mirror their disk layout exactly and are read in place, so
//! parsing a block costs a bounds check rather than a copy. Nothing here
//! performs I/O; higher layers supply block buffers.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod allocation;
pub mod bitmap;
pub mod btree;
pub mod btree_build;
pub mod catalog_seek;
pub mod checksum;
pub mod cpu;
pub mod crc32c;
pub mod directory;
pub mod error;
pub mod extent;
pub mod free_queue;
pub mod fusion;
pub mod gpt;
pub mod inode_record;
pub mod integrity;
pub mod jrec;
pub mod le;
pub mod nx;
pub mod object;
pub mod omap;
pub mod orphan;
pub mod pod;
pub mod sha256;
pub mod snapshot;
pub mod sort;
pub mod space_budget;
pub mod spaceman;
pub mod symlink;
pub mod timestamp;
pub mod unicode;
pub mod volume;
pub mod volume_select;
pub mod writeback;
pub mod xattr_stream;
pub mod xfield;
mod xfield_read;

pub use error::{Error, Result};
pub use object::{Oid, Paddr, Xid};
