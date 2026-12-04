#!/usr/bin/perl
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# harness/kvm/bench.py's workloads, on macOS, for its own APFS driver.
#
#   perl bench.pl DEV MNT LABEL TREE.tar
#
# MNT is a fresh APFS volume, DEV the device diskutil mounts it from (a cold
# read unmounts and mounts it again), TREE.tar the tree `untar` extracts
# (`python3 harness/kvm/bench.py tree TREE.tar` makes the same one bench.py
# extracts). Prints `BENCH {json}` lines that `bench.py summary` reads.
#
# On Linux fsync(2) reaches the disk (a cache flush and a FUA write); on
# macOS it does not, and F_FULLFSYNC does. The fsync workloads run both
# ways, the F_FULLFSYNC rows named with "-full".
use strict;
use warnings;
use Fcntl qw(O_RDWR O_WRONLY O_RDONLY O_CREAT O_TRUNC O_APPEND SEEK_SET);
use IO::Handle;
use Time::HiRes qw(time);

my ($dev, $mnt, $label, $tree) = @ARGV;
die "usage: bench.pl DEV MNT LABEL TREE.tar\n" unless $tree;
my $MiB = 1 << 20;
my $F_FULLFSYNC = 51;

sub emit {
    my ($test, $value, $unit, $lat) = @_;
    my $row = sprintf('{"label": "%s", "test": "%s", "value": %.2f, "unit": "%s"', $label, $test, $value, $unit);
    if ($lat && @$lat) {
        my @ms = sort { $a <=> $b } map { $_ * 1000 } @$lat;
        for my $p (50, 90, 99) {
            my $i = int(@ms * $p / 100);
            $i = $#ms if $i > $#ms;
            $row .= sprintf(', "p%d": %.3f', $p, $ms[$i]);
        }
        $row .= sprintf(', "max": %.3f', $ms[-1]);
    }
    print "BENCH $row}\n";
    STDOUT->flush;
}

sub sync_fh {
    my ($fh, $full) = @_;
    if ($full) {
        fcntl($fh, $F_FULLFSYNC, 0) or die "F_FULLFSYNC: $!\n";
    } else {
        $fh->sync or die "fsync: $!\n";
    }
}

sub cold {
    system("diskutil unmount $mnt >/dev/null") == 0 or die "unmount $mnt failed\n";
    system("diskutil mount $dev >/dev/null") == 0 or die "mount $dev failed\n";
}

sub create {
    my $n = 5000;
    mkdir "$mnt/create" or die;
    my @names = map { sprintf "$mnt/create/file-%05d", $_ } 0 .. $n - 1;
    my $t = time;
    for my $p (@names) {
        sysopen(my $fh, $p, O_CREAT | O_WRONLY, 0644) or die "$p: $!\n";
        close $fh;
    }
    emit("create", $n / (time - $t), "files/s");
}

sub create_fsync {
    my ($full) = @_;
    my $n = 500;
    my $d = "$mnt/create-fsync" . ($full ? "-full" : "");
    mkdir $d or die;
    my $block = "x" x 4096;
    my $t = time;
    for my $i (0 .. $n - 1) {
        sysopen(my $fh, sprintf("$d/file-%04d", $i), O_CREAT | O_WRONLY, 0644) or die;
        syswrite($fh, $block);
        sync_fh($fh, $full);
        close $fh;
    }
    emit("create-fsync" . ($full ? "-full" : ""), $n / (time - $t), "files/s");
}

sub sequential {
    my $mib = 256;
    my $chunk = join "", map { chr(int(rand(256))) } 1 .. 4096;
    $chunk x= 256;
    my $t = time;
    sysopen(my $fh, "$mnt/seq", O_CREAT | O_WRONLY | O_TRUNC, 0644) or die;
    syswrite($fh, $chunk) for 1 .. $mib;
    sync_fh($fh, 1);
    close $fh;
    emit("seq-write", $mib / (time - $t), "MiB/s");
    cold();
    $t = time;
    sysopen($fh, "$mnt/seq", O_RDONLY) or die;
    my $buf;
    1 while sysread($fh, $buf, $MiB);
    close $fh;
    emit("seq-read", $mib / (time - $t), "MiB/s");
    unlink "$mnt/seq";
}

sub random_overwrite {
    my ($full) = @_;
    my ($mib, $n) = (64, 2000);
    srand(5);
    my $chunk = join "", map { chr(int(rand(256))) } 1 .. 4096;
    $chunk x= 256;
    sysopen(my $fh, "$mnt/random", O_CREAT | O_WRONLY | O_TRUNC, 0644) or die;
    syswrite($fh, $chunk) for 1 .. $mib;
    sync_fh($fh, 1);
    close $fh;
    sysopen($fh, "$mnt/random", O_WRONLY) or die;
    my $block = substr($chunk, 0, 4096);
    my @lat;
    for (1 .. $n) {
        my $at = int(rand($mib * $MiB / 4096)) * 4096;
        my $t = time;
        sysseek($fh, $at, SEEK_SET);
        syswrite($fh, $block);
        sync_fh($fh, $full);
        push @lat, time - $t;
    }
    close $fh;
    my $sum = 0;
    $sum += $_ for @lat;
    emit("rand-overwrite" . ($full ? "-full" : ""), $n / $sum, "ops/s", \@lat);
    unlink "$mnt/random";
}

sub fsync_append {
    my ($full) = @_;
    my $n = 1000;
    my $p = "$mnt/append" . ($full ? "-full" : "");
    sysopen(my $fh, $p, O_CREAT | O_WRONLY | O_APPEND, 0644) or die;
    my $block = "y" x 4096;
    my @lat;
    for (1 .. $n) {
        my $t = time;
        syswrite($fh, $block);
        sync_fh($fh, $full);
        push @lat, time - $t;
    }
    close $fh;
    my $sum = 0;
    $sum += $_ for @lat;
    emit("fsync-append" . ($full ? "-full" : ""), $n / $sum, "ops/s", \@lat);
}

sub untar {
    mkdir "$mnt/untar" or die;
    my $t = time;
    system("tar", "-xf", $tree, "-C", "$mnt/untar") == 0 or die "tar failed\n";
    system("sync");
    emit("untar", 5000 / (time - $t), "files/s");
}

# listxattr(2) is syscall 240 on Darwin; Perl has no wrapper for it.
my $xattrs = 1;
sub survey {
    my $n = 0;
    my $buf = "\0" x 65536;
    my @dirs = ("$mnt/untar");
    while (my $d = pop @dirs) {
        opendir(my $dh, $d) or die "$d: $!\n";
        for my $e (readdir $dh) {
            next if $e eq "." || $e eq "..";
            my $p = "$d/$e";
            my @st = lstat $p or die;
            if ($xattrs && syscall(240, $p, $buf, 65536, 1) < 0) {
                $xattrs = 0;
            }
            push @dirs, $p if -d _;
            $n++;
        }
        closedir $dh;
    }
    return $n;
}

sub walk {
    cold();
    my $t = time;
    my $n = survey();
    emit("walk-cold", $n / (time - $t), "entries/s");
    $t = time;
    survey();
    emit("walk-warm", $n / (time - $t), "entries/s");
    print "BENCH-NOTE listxattr " . ($xattrs ? "listed" : "unavailable: lstat only") . "\n";
}

create();
create_fsync(0);
create_fsync(1);
sequential();
random_overwrite(0);
random_overwrite(1);
fsync_append(0);
fsync_append(1);
untar();
walk();
