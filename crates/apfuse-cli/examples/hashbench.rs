// SPDX-License-Identifier: MIT OR GPL-2.0-only
fn main() {
    let data = vec![0x5Au8; 4096];
    let iters = 200_000;
    let t = std::time::Instant::now();
    let mut acc = 0u8;
    for _ in 0..iters {
        acc ^= apfuse_crypto::sha256::digest(&data)[0];
    }
    let dt = t.elapsed().as_secs_f64();
    println!(
        "sha256 4KiB: {:.2} MB/s ({:.2} us/block) [{acc}]",
        (iters * 4096) as f64 / dt / 1e6,
        dt / iters as f64 * 1e6
    );

    let t = std::time::Instant::now();
    let mut c = 0u32;
    for _ in 0..iters {
        c = c.wrapping_add(apfuse_core::checksum::fletcher64(&data) as u32);
    }
    let dt = t.elapsed().as_secs_f64();
    println!(
        "fletcher64 4KiB: {:.2} MB/s ({:.2} us/block) [{c}]",
        (iters * 4096) as f64 / dt / 1e6,
        dt / iters as f64 * 1e6
    );
}
