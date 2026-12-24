#!/usr/bin/env perl
#
# gostsum (GOST R 34.11-94) and gost12sum (GOST R 34.11-2012) with the
# examples of the standards: RFC 5831 7.3 and the files of etalon/, whose
# digests are in etalon/dgst.result (M1 and M2 are the examples of RFC 6986).
#
# Usage: sumtools.pl GOSTSUM GOST12SUM ETALON_DIR
#
# Not a .t file: it needs neither the engine nor the provider, so it is run
# once and not by "prove ... :: engine|provider".

use strict;
use warnings;
use Test2::V0;
use File::Spec;
use File::Temp qw(tempdir);

my ($gostsum, $gost12sum, $etalon) = @ARGV;
die "Usage: $0 GOSTSUM GOST12SUM ETALON_DIR\n" unless defined $etalon;

my $dir = tempdir(CLEANUP => 1);

sub write_file {
    my ($name, $data) = @_;
    my $path = File::Spec->catfile($dir, $name);
    open(my $fh, '>:raw', $path) or die "$path: $!";
    print $fh $data;
    close($fh);
    return $path;
}

sub read_file {
    my ($path) = @_;
    open(my $fh, '<:raw', $path) or die "$path: $!";
    local $/;
    my $data = <$fh>;
    close($fh);
    return $data;
}

# Runs "TOOL OPTIONS FILES [< STDIN]"; returns the output and the exit code
sub run {
    my ($tool, $opts, $files, $stdin) = @_;
    my $cmd = join(' ', qq{"$tool"}, ($opts ne '' ? $opts : ()),
                   map { qq{"$_"} } @$files);
    $cmd .= qq{ < "$stdin"} if defined $stdin;
    my $out = `$cmd 2>&1`;
    $out =~ s/\r//g;
    return ($out, $? >> 8);
}

subtest 'gostsum: GOST R 34.11-94' => sub {
    # RFC 5831 7.3.1 and 7.3.2, the test parameter set (-t); the RFC writes
    # the digest from the most significant byte, as gostsum prints it
    my $m1 = write_file('rfc5831-1', 'This is message, length=32 bytes');
    my $m2 = write_file('rfc5831-2', 'Suppose the original message has length = 50 bytes');
    my $h1 = 'faff37a615a816691cff3ef8b68ca247e09525f39f8119832eb81975d366c4b1';
    my $h2 = '0852f5623b89dd57aeb4781fe54df14eeafbc1350613763a0d770aa657ba1a47';

    my ($out, $rc) = run($gostsum, '-t', [$m1]);
    is($out, "$h1 $m1\n", 'RFC 5831 7.3.1');
    ($out, $rc) = run($gostsum, '-t', [$m2]);
    is($out, "$h2 $m2\n", 'RFC 5831 7.3.2');
    ($out, $rc) = run($gostsum, '-t', [], $m2);
    is($out, "$h2 -\n", 'RFC 5831 7.3.2 from stdin');

    # The CryptoPro parameter set (the default) has no example in the
    # standards; these are the digests of GoGOST and of the published
    # tables, byte-reversed as gostsum prints them
    my $a = write_file('a', 'a');
    my $abc = write_file('abc', 'abc');
    ($out, $rc) = run($gostsum, '', [$a, $abc]);
    is($out, "1130402fcfaaf1ef3c13e3173f105a715580f7c97900af37bf832128dd524ce7 $a\n"
           . "2cd42ff986293b167e994381ed59747414dd24953677762d39d718bf6d0585b2 $abc\n",
       'CryptoPro parameter set: "a" and "abc"');

    # The empty message: RFC 5831 6, step 2.5, computes chi(0^256, H) for
    # it too. Some other implementations (GoGOST, the published tables:
    # 981e5f3c... in their byte order) skip that step for an empty message.
    my $empty = write_file('empty', '');
    ($out, $rc) = run($gostsum, '', [$empty]);
    is($out, "c8e4ab8adee2a747cf3eb5c38274e1e73a4719f35819fb10ca27cebb1fbc253f $empty\n",
       'the empty message, as RFC 5831 6 computes it');

    # Checking
    my ($gen) = run($gostsum, '-t', [$m1, $m2]);
    my $list = write_file('list94', $gen);
    ($out, $rc) = run($gostsum, '-t -c', [$list]);
    is($rc, 0, '-c accepts its own list');
    ($out, $rc) = run($gostsum, '-t -v -c', [$list]);
    is($out, "$m1\tOK\n$m2\tOK\n", '-v -c names the files');
    my $bad = read_file($list);
    $bad =~ s/^f/0/;
    $bad = write_file('bad94', $bad);
    ($out, $rc) = run($gostsum, '-t -c', [$bad]);
    is($rc, 1, '-c rejects a wrong digest');
    like($out, qr/check failed for '\Q$m1\E'/, '... and names the file');

    ($out, $rc) = run($gostsum, '', [File::Spec->catfile($dir, 'no-such-file')]);
    is($rc, 1, 'a missing file is an error');
};

subtest 'gost12sum: GOST R 34.11-2012' => sub {
    my %expected;
    foreach my $line (split /\n/, read_file(File::Spec->catfile($etalon, 'dgst.result'))) {
        $expected{$2}{$1} = $3 if $line =~ /^md_gost12_(256|512)\((\w+)\)= ([0-9a-f]+)/;
    }
    # M7 is 4 GB and more, made by etalon/make4Gb: not here
    my @files = grep { -e File::Spec->catfile($etalon, $_) } sort keys %expected;
    ok(@files >= 7, 'the files of etalon/');

    foreach my $name (@files) {
        my $file = File::Spec->catfile($etalon, $name);
        my ($out) = run($gost12sum, '', [$file]);
        is($out, "$expected{$name}{256} $file\n", "$name, 256 bits");
        ($out) = run($gost12sum, '-l', [$file]);
        is($out, "$expected{$name}{512} $file\n", "$name, 512 bits");
    }

    my $m1 = File::Spec->catfile($etalon, 'M1');
    my $m2 = File::Spec->catfile($etalon, 'M2');
    my ($out, $rc) = run($gost12sum, '', [], $m1);
    is($out, "$expected{M1}{256} -\n", 'M1 from stdin');

    # File names from stdin (-x)
    my $names = write_file('names', "$m1\n$m2\n");
    ($out, $rc) = run($gost12sum, '-x', [], $names);
    is($out, "$expected{M1}{256} $m1\n$expected{M2}{256} $m2\n", '-x reads the names from stdin');

    # Checking, 256 and 512 bits
    foreach my $opt ('', '-l') {
        my $bits = $opt ? 512 : 256;
        my ($list) = run($gost12sum, $opt, [$m1, $m2]);
        $list = write_file("list$bits", $list);
        ($out, $rc) = run($gost12sum, '-c', [$list]);
        is($rc, 0, "-c accepts its own list, $bits bits");
        ($out, $rc) = run($gost12sum, '-v -c', [$list]);
        is($out, "$m1\tOK\n$m2\tOK\n", "-v -c names the files, $bits bits");
        my $bad = read_file($list);
        $bad =~ s/^(.)/$1 eq '0' ? '1' : '0'/e;
        $bad = write_file("bad$bits", $bad);
        ($out, $rc) = run($gost12sum, '-c', [$bad]);
        is($rc, 1, "-c rejects a wrong digest, $bits bits");
        like($out, qr/\Q$m1\E: GOST hash sum check failed/, '... and names the file');
    }
};

done_testing();
