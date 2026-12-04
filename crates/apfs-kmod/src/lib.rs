// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The APFS engine, built for the Linux kernel.
//!
//! This crate is the whole of the filesystem's logic as the kernel module
//! runs it: the same `apfuse-fs` engine the FUSE mount uses, compiled
//! freestanding for the kernel's target with the kernel's code-generation
//! settings and linked into `apfs.ko` as one relocatable object. The module's
//! C files are Linux glue only. They translate VFS calls into the functions
//! exported here, move bytes between the page cache and the block device, and
//! supply memory, logging and block I/O through `rt` and `dev`.
//!
//! The interface is plain C: one opaque handle per mount, negative errno
//! returns, `#[repr(C)]` structures that `kmod/apfs_engine.h` mirrors, and
//! callbacks where the engine hands back a sequence. Every exported name
//! starts `apfs_engine_`, which is how the module's link keeps the rest of
//! this library to itself. An encrypted volume's keys are C objects too,
//! made and used through `crypto`.
//!
//! Nothing here depends on the kernel's own Rust support, so the module
//! builds against any kernel the C glue builds against, with any Rust
//! toolchain that can target it.

#![no_std]

extern crate alloc;

mod crypto;
mod data;
mod dev;
mod dir;
mod errno;
mod inode;
mod mount;
pub mod rt;
mod snapshot;
