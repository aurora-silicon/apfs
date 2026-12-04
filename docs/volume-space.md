# Volume quotas and reservations

APFS volumes share a container's free blocks. A quota caps a volume's net
physical ownership, including its metadata. A reservation protects capacity
for one volume against allocations by its siblings. The space manager records
the sum of the live volume reservations and the portion already charged.
For each volume, its contribution to that charge is the smaller of its
reservation and its current allocated-block count.
[Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) ·
[Independent Linux checker](https://github.com/linux-apfs/apfsprogs/blob/b9c4cb404f88ffab6c4f260bbab29a8fb4784907/apfsck/super.c#L872)

The kernel module on the published branch was also observed exceeding a
configured quota. Use read-only kernel mounts for containers with these
policies while the kernel enforcement changes await validation.

The Rust allocation check reads each populated volume slot at the selected
checkpoint, including slots following a gap. It verifies both space-manager
totals and detects a volume already above quota. The CLI displays configured
limits in filesystem blocks. On the M2 Pro, a read-only whole-device scan
found four APFS containers and zero configured quotas or reservations.

The userspace writer excludes unused sibling reservations from physical
allocation. It checks quota against the final ownership change after
copy-on-write and tree updates. FUSE reports the effective allowance in
`f_bavail`. Overwriting exclusively owned blocks can succeed with zero quota
remaining. Writing a shared block can require an additional physical block
and return `EDQUOT`. A frozen snapshot created by this writer has no
independent block reservation. Its live volume remains charged for storage
retained by the snapshot.

On quota volumes, small pending FUSE batches can try the next mutation in
memory. Previously staged blocks are shared by reference and allocator state
is copied on first mutation. A quota refusal discards the candidate. Larger
staged indices publish once before attempting a separate operation. This
keeps a long sequence of small attribute replacements from requiring a
checkpoint per syscall.

On a writable volume with space limits, the FUSE frontend requests direct
I/O on writable handles when the kernel can also support shared mappings on
those handles. Read-only handles keep the page cache. This prevents Linux
write-through folios from showing rejected bytes after a failed overwrite.
Kernels lacking that negotiated feature retain the previous buffered
behavior. Immediate cache coherence after a refusal remains unverified there.

## Reproducing the Linux tests

The fixture generator takes a regular image with two live volumes in slots
0 and 2 and creates a new image. Its `quota` fixture gives slot 0 ten free
quota blocks. Its `sibling` fixture gives slot 2 almost all the remaining
container capacity. The `bounded` fixture leaves room for snapshot and clone
tests. Each starts with matching volume and space-manager counters.
[Fixture generator](../harness/oracle/volume-space.py)

With the `quota` fixture mounted at `MOUNT`, run
`python3 harness/linux/volume-space.py quota MOUNT`. Cold-mount it read-only
and run `verify-quota`. The `release` action on a writable mount tests space
reuse after unlink. On fresh copies, `race` and `verify-race` check competing
streamed attribute allocations. On `bounded`, run `share`, `verify-share`
and `retry-share` across mounts to check a cached read handle, a shared
mapping, a denied COW write and a later accepted write. For `sibling`, run
the `sibling` action on slot 0 and the `owner` action on slot 2, then cold
verify slot 2 with `verify-owner`. [Volume workload](../harness/linux/volume-space.py)

In the original failure, the writer committed 70 blocks on a volume capped at
16 and left the container's reserve charge stale. Unmodified Linux `apfsck`
accepted the starting fixture and rejected the result. The revised userspace
writer preserved the quota on disk. The checker accepted images after quota
refusal, competing writes, use of a sibling's own reserve, clone COW,
snapshot retention and snapshot deletion. Native macOS verification of these
specific policy fixtures is still outstanding. The original checksum-valid
over-quota and stale-reservation images remain negative controls.

The macOS oracle accepts a directory containing the returned images.
`python3 harness/oracle/check-volume-space.py check IMAGE_DIRECTORY` attaches
each image read-only, runs Apple's checker, selects the fixture volume by
name within its attached container, and verifies its contents. The snapshot
case checks both current and frozen data. The `benchmark` action runs the
replacement workload on four writable copies of `publish-bounded-seed.img`.
[Native check and benchmark](../harness/oracle/check-volume-space.py)
