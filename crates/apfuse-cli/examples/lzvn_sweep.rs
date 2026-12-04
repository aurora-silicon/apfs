// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Expand every compressed file macOS holds, and check it byte for byte.
//!
//! LZVN has no published specification; the opcode table in `apfuse-compress`
//! was worked out from compressed files whose contents were already known.
//! This is what checks it: the system's own binaries are compressed, macOS
//! will hand over both the compressed form and the expanded one, and the two
//! have to agree. Twenty thousand files is the usual sweep.
//!
//!     cargo run --release -p apfuse-cli --example lzvn_sweep -- /bin /usr/bin
//!
//! macOS only: `com.apple.decmpfs` is hidden from an ordinary `listxattr`, so
//! reading it needs `XATTR_SHOWCOMPRESSION`.

#[cfg(target_os = "macos")]
fn main() {
    use std::path::Path;

    let roots: Vec<String> = std::env::args().skip(1).collect();
    let roots = if roots.is_empty() {
        vec![
            "/bin".into(),
            "/usr/bin".into(),
            "/usr/lib".into(),
            "/System/Library/Frameworks".into(),
        ]
    } else {
        roots
    };

    let mut checked = 0u64;
    let mut wrong = 0u64;
    let mut skipped = 0u64;
    for root in &roots {
        walk(Path::new(root), &mut |path| match check(path) {
            Some(Ok(())) => checked += 1,
            Some(Err(why)) => {
                wrong += 1;
                if wrong <= 10 {
                    eprintln!("{}: {why}", path.display());
                }
            }
            None => skipped += 1,
        });
    }
    println!("expanded {checked} files, {wrong} wrong, {skipped} not compressed this way");
    if wrong > 0 {
        std::process::exit(1);
    }
}

#[cfg(target_os = "macos")]
fn walk(dir: &std::path::Path, f: &mut impl FnMut(&std::path::Path)) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        match e.file_type() {
            Ok(t) if t.is_symlink() => {}
            Ok(t) if t.is_dir() => walk(&path, f),
            Ok(t) if t.is_file() => f(&path),
            _ => {}
        }
    }
}

/// `None` when the file is not LZVN in a resource fork.
#[cfg(target_os = "macos")]
fn check(path: &std::path::Path) -> Option<Result<(), String>> {
    const CHUNK: usize = 64 << 10;

    let header = xattr(path, c"com.apple.decmpfs")?;
    if header.len() < 16 || header[..4] != *b"fpmc" {
        return None;
    }
    let kind = u32::from_le_bytes(header[4..8].try_into().ok()?);
    let size = u64::from_le_bytes(header[8..16].try_into().ok()?) as usize;
    if kind != 8 {
        return None;
    }
    let fork = xattr(path, c"com.apple.ResourceFork")?;
    let want = std::fs::read(path).ok()?;
    if want.len() != size {
        return Some(Err(format!(
            "file is {} bytes, header says {size}",
            want.len()
        )));
    }

    let pieces = size.div_ceil(CHUNK);
    if fork.len() < (pieces + 1) * 4 {
        return Some(Err("resource fork has no chunk table".into()));
    }
    let offsets: Vec<usize> = fork[..(pieces + 1) * 4]
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize)
        .collect();

    let mut out = vec![0u8; CHUNK];
    for i in 0..pieces {
        let (start, end) = (offsets[i], offsets[i + 1]);
        if end < start || end > fork.len() {
            return Some(Err(format!("piece {i} is not inside the fork")));
        }
        let produced = (size - i * CHUNK).min(CHUNK);
        let piece = &fork[start..end];
        let expanded = &mut out[..produced];
        if piece.len() == produced + 1 {
            expanded.copy_from_slice(&piece[1..]);
        } else if let Err(e) = apfuse_compress::lzvn::decompress(piece, expanded) {
            return Some(Err(format!("piece {i}: {e:?}")));
        }
        if expanded != &want[i * CHUNK..i * CHUNK + produced] {
            return Some(Err(format!("piece {i} expands to the wrong bytes")));
        }
    }
    Some(Ok(()))
}

#[cfg(target_os = "macos")]
fn xattr(path: &std::path::Path, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;

    /// Without this the attribute holding a compressed file is hidden.
    const SHOWCOMPRESSION: libc::c_int = 0x0020;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: both pointers are valid C strings; a null buffer with zero
    // length asks only for the size, which is what the call is documented to
    // answer.
    let len = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            SHOWCOMPRESSION,
        )
    };
    if len < 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: the buffer is `len` bytes, which is what the call above said the
    // value occupies.
    let got = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            SHOWCOMPRESSION,
        )
    };
    if got < 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("lzvn_sweep reads macOS's own compressed files; there are none here");
}
