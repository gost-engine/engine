#!/usr/bin/perl
#
# CMS messages made and read with the openssl command: signed data, encryption
# for a certificate (key transport) and with a key that both sides have. The
# messages of the standards are in 07-standards.t.
#
use strict;
use warnings;
use Test2::V0;
use File::Spec;
use FindBin;
use lib "$FindBin::Bin";
use Utils;

my $target = $ARGV[0] // '';
skip_all('Use: 08-cms.t engine|provider') unless $target =~ /^(engine|provider)$/;

my $openssl_bin = $ENV{OPENSSL_PROGRAM} || "openssl";
# CMS is complete with the engine
my $level = $target eq 'provider' ? Utils::provider_cms_level($openssl_bin) : 2;
skip_all('CMS of OpenSSL 4.1, or patched 4.0, is needed for the provider') if $level < 1;

my $null = File::Spec->devnull();
my $tmp = "cms08_$$";
END { unlink glob("$tmp.*") if defined $tmp }

my $text = "The text of the message\n" x 100;
write_file("$tmp.txt", $text);

# [ algorithm, parameter set ]
my @keys = ([ 'gost2001', 'A' ], [ 'gost2012_256', 'TCA' ], [ 'gost2012_512', 'A' ]);
my @omac = ('magma-ctr-acpkm-omac', 'kuznyechik-ctr-acpkm-omac');
my @ciphers = ('gost89', 'magma-ctr-acpkm', 'kuznyechik-ctr-acpkm');

foreach my $key (@keys) {
    my ($alg, $paramset) = @$key;
    system("$openssl_bin req -x509 -newkey $alg -pkeyopt paramset:$paramset -nodes -subj /CN=$alg"
        . " -keyout $tmp.$alg.key -out $tmp.$alg.crt 2>$null") == 0 or die "no certificate of $alg";
}

sub write_file {
    my ($name, $data) = @_;
    open my $f, ">:raw", $name or die "$name: $!";
    print $f $data;
    close $f;
}

sub read_file {
    my ($name) = @_;
    open my $f, "<:raw", $name or return '';
    local $/;
    return <$f> // '';
}

# Makes the message $tmp.msg, returns the output of openssl for an error
sub make {
    my ($args) = @_;
    unlink "$tmp.msg";
    my $out = `$openssl_bin cms $args -binary -in $tmp.txt -outform DER -out $tmp.msg 2>&1`;
    return $? == 0 ? '' : "cannot make the message: $out";
}

# Reads $tmp.msg, returns the text only if there is no error
sub get {
    my ($args) = @_;
    unlink "$tmp.out";
    my $out = `$openssl_bin cms $args -binary -inform DER -in $tmp.msg -out $tmp.out 2>&1`;
    return $? == 0 ? read_file("$tmp.out") : "error: $out";
}

# Changes the first place with $from (it has to be there) or the last byte
sub damage {
    my ($from) = @_;
    my $message = read_file("$tmp.msg");
    my $pos = defined $from ? index($message, $from) : length($message) - 1;
    die "nothing to change" if $pos < 0;
    substr($message, $pos, 1) ^= "\1";
    write_file("$tmp.msg", $message);
}

subtest 'signed data' => sub {
    plan(@keys * 2 * 3);
    foreach my $key (@keys) {
        my $name = $key->[0];
        # with the signed attributes and without them: the text is signed
        foreach my $option ('', '-noattr') {
            is(make("-sign -nodetach $option -signer $tmp.$name.crt -inkey $tmp.$name.key"), '',
                "$name $option: sign");
            is(get("-verify -CAfile $tmp.$name.crt"), $text, "$name $option: verify");
            damage("The text");
            like(get("-verify -CAfile $tmp.$name.crt"), qr/erification failure|signature_mismatch|verify error/i,
                "$name $option: changed text");
        }
    }
};

subtest 'encryption with a certificate' => sub {
    skip_all('CMS of OpenSSL has no key transport with the keys of a provider') if $level < 2;
    # Only the old cipher is for the old keys
    my @tests = ([ 'gost2001', 'gost89' ]);
    foreach my $key ('gost2012_256', 'gost2012_512') {
        push @tests, map { [ $key, $_ ] } @ciphers, @omac;
    }
    plan(2 * @tests + 2 * @omac);
    foreach my $test (@tests) {
        my ($key, $cipher) = @$test;
        is(make("-encrypt -$cipher -recip $tmp.$key.crt"), '', "$key, $cipher: encrypt");
        my $cmd = "-decrypt -recip $tmp.$key.crt -inkey $tmp.$key.key";
        is(get($cmd), $text, "$key, $cipher: decrypt");
        next unless $cipher =~ /omac/;
        # The MAC is the last
        damage();
        like(get($cmd), qr/bad mac/, "$key, $cipher: changed MAC");
    }
};

subtest 'encryption with a key' => sub {
    # The MAC is not in EncryptedData of OpenSSL, no ciphers with it here
    plan(3 * @ciphers);
    my ($key, $other) = ('00112233445566778899aabbccddeeff' x 2, '11' x 32);
    foreach my $cipher (@ciphers) {
        is(make("-EncryptedData_encrypt -$cipher -secretkey $key"), '', "$cipher: encrypt");
        is(get("-EncryptedData_decrypt -secretkey $key"), $text, "$cipher: decrypt");
        isnt(get("-EncryptedData_decrypt -secretkey $other"), $text, "$cipher: another key");
    }
};

done_testing;
