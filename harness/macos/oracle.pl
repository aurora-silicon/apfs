#!/usr/bin/perl
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Where macOS's APFS puts a block of a file that is overwritten: back where it
# was, or somewhere new. The answer is the data-overwrite policy apfs-linux-rs
# follows (docs/kmod.md, "Overwriting file data").
#
#   perl oracle.pl DIR
#
# DIR is a directory on a scratch APFS volume. For each case a file is
# written and made durable (F_FULLFSYNC), the device offset of one of its
# blocks is asked for (F_LOG2PHYS_EXT), the block is overwritten and made
# durable again, and the offset asked for again:
#   fresh       a file written and synced once
#   aged        the same after a sync(2) and a pause, so a checkpoint has
#               certainly published the first copy
#   cloned      a file that clonefile(2) (cp -c) shares with another
#   partial     512 bytes rewritten in the middle of a block, not all of it
#   extended    a write past the end that also rewrites the last block
use strict;
use warnings;
use Fcntl qw(O_RDWR O_CREAT O_TRUNC SEEK_SET);
use Time::HiRes qw(sleep);

my $F_FULLFSYNC    = 51;
my $F_LOG2PHYS_EXT = 65;
my $BS = 4096;
my $dir = shift or die "usage: oracle.pl DIR\n";

# struct log2phys { u_int32_t l2p_flags; off_t l2p_contigbytes; off_t l2p_devoffset; }
# macOS <sys/fcntl.h> wraps struct log2phys in #pragma pack(4), so there is no
# padding between l2p_flags and l2p_contigbytes (20 bytes total).
# In: contigbytes = how far to look, devoffset = the file offset.
sub phys {
    my ($fh, $off) = @_;
    my $buf = pack("L q q", 0, $BS, $off);
    fcntl($fh, $F_LOG2PHYS_EXT, $buf) or die "F_LOG2PHYS_EXT: $!\n";
    my (undef, $contig, $dev) = unpack("L q q", $buf);
    return $dev;
}

sub durable {
    my ($fh) = @_;
    fcntl($fh, $F_FULLFSYNC, 0) or die "F_FULLFSYNC: $!\n";
}

sub fill {
    my ($len, $byte) = @_;
    return chr($byte) x $len;
}

sub make {
    my ($path, $blocks) = @_;
    sysopen(my $fh, $path, O_RDWR | O_CREAT | O_TRUNC, 0644) or die "$path: $!\n";
    for my $i (0 .. $blocks - 1) {
        syswrite($fh, fill($BS, 0x41 + $i % 26)) == $BS or die "write: $!\n";
    }
    durable($fh);
    return $fh;
}

sub overwrite {
    my ($fh, $off, $len) = @_;
    sysseek($fh, $off, SEEK_SET) or die "seek: $!\n";
    syswrite($fh, fill($len, 0x7a)) == $len or die "write: $!\n";
    durable($fh);
}

sub report {
    my ($case, $before, $after) = @_;
    printf "ORACLE %-9s before %d after %d: %s\n", $case, $before, $after,
        $before == $after ? "in place" : "moved";
}

my $at = 8 * $BS;

{
    my $fh = make("$dir/fresh", 64);
    my $before = phys($fh, $at);
    overwrite($fh, $at, $BS);
    report("fresh", $before, phys($fh, $at));
    close $fh;
}
{
    my $fh = make("$dir/aged", 64);
    close $fh;
    system("sync");
    sleep(6);
    sysopen($fh, "$dir/aged", O_RDWR) or die;
    my $before = phys($fh, $at);
    overwrite($fh, $at, $BS);
    report("aged", $before, phys($fh, $at));
    close $fh;
}
{
    my $fh = make("$dir/cloned", 64);
    close $fh;
    system("cp", "-c", "$dir/cloned", "$dir/cloned-copy") == 0 or die "cp -c failed\n";
    sysopen($fh, "$dir/cloned", O_RDWR) or die;
    my $before = phys($fh, $at);
    overwrite($fh, $at, $BS);
    report("cloned", $before, phys($fh, $at));
    sysopen(my $copy, "$dir/cloned-copy", O_RDWR) or die;
    printf "ORACLE %-9s the clone's block is at %d\n", "cloned", phys($copy, $at);
    close $fh;
    close $copy;
}
{
    my $fh = make("$dir/partial", 64);
    close $fh;
    system("sync");
    sleep(6);
    sysopen($fh, "$dir/partial", O_RDWR) or die;
    my $before = phys($fh, $at);
    overwrite($fh, $at + 1024, 512);
    report("partial", $before, phys($fh, $at));
    close $fh;
}
{
    my $fh = make("$dir/extended", 63);
    close $fh;
    system("sync");
    sleep(6);
    sysopen($fh, "$dir/extended", O_RDWR) or die;
    my $last = 62 * $BS;
    my $before = phys($fh, $last);
    overwrite($fh, $last + 2048, $BS);
    report("extended", $before, phys($fh, $last));
    close $fh;
}
