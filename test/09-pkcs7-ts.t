#!/usr/bin/perl
#
# Signatures and encryption of PKCS#7 (openssl smime), CMS with the default
# digest of the key, and time stamps of RFC 3161 (openssl ts) with GOST keys
# and digests.
# With the provider OpenSSL needs the patches openssl-pkcs7-provider-sign and
# openssl-ts-provider-digests (CI: 4.0 only, 3.x is tested with the engine).
#
use strict;
use warnings;
use Test2::V0;
use File::Spec;
use FindBin;
use lib "$FindBin::Bin";

my $target = $ARGV[0] // '';
skip_all('Use: 09-pkcs7-ts.t engine|provider') unless $target =~ /^(engine|provider)$/;
skip_all('PKCS#7 and time stamps with the keys of a provider need patched OpenSSL')
    if $target eq 'provider' && !$ENV{PKCS7_PATCHED_OPENSSL};

my $openssl_bin = $ENV{OPENSSL_PROGRAM} || "openssl";
my $null = File::Spec->devnull();
my $tmp = "pkcs7ts09_$$";
END { unlink glob("$tmp.*") if defined $tmp }

my $text = "The text of the message\n" x 10;
write_file("$tmp.txt", $text);

# [ algorithm, parameter set, its digest, OID of the digest, OID of the key ]
my @keys = (
    [ 'gost2001', 'A', 'md_gost94', '1.2.643.2.2.9', '1.2.643.2.2.19' ],
    [ 'gost2012_256', 'TCA', 'md_gost12_256', '1.2.643.7.1.1.2.2', '1.2.643.7.1.1.1.1' ],
    [ 'gost2012_512', 'A', 'md_gost12_512', '1.2.643.7.1.1.2.3', '1.2.643.7.1.1.1.2' ],
);

foreach my $key (@keys) {
    my ($alg, $paramset) = @$key;
    run("req -x509 -newkey $alg -pkeyopt paramset:$paramset -nodes -subj /CN=$alg"
        . " -keyout $tmp.$alg.key -out $tmp.$alg.crt") or die "no certificate of $alg";
    # A time stamping authority needs this extended key usage
    run("req -x509 -key $tmp.$alg.key -subj /CN=tsa-$alg"
        . " -addext extendedKeyUsage=critical,timeStamping -out $tmp.$alg.tsa.crt")
        or die "no TSA certificate of $alg";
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

# Runs openssl with |args|, true on success; the output is in $tmp.log
sub run {
    my ($args) = @_;
    system("$openssl_bin $args >$tmp.log 2>&1");
    return $? == 0;
}

sub output {
    open my $f, "<", "$tmp.log" or return '';
    local $/;
    return <$f> // '';
}

# The OIDs of digestAlgorithm in the SignerInfo of a CMS message (DER)
sub signer_digest {
    my ($file) = @_;
    my $out = `$openssl_bin cms -cmsout -print -inform DER -in $file 2>$null`;
    my ($oid) = $out =~ /signerInfos:.*?digestAlgorithm:\s*algorithm:[^\n]*\(([\d.]+)\)/s;
    return $oid // '';
}

subtest 'PKCS#7 signatures (smime)' => sub {
    plan(@keys * 5);
    foreach my $key (@keys) {
        my ($alg, undef, $md) = @$key;
        my $sign = "smime -sign -in $tmp.txt -signer $tmp.$alg.crt -inkey $tmp.$alg.key";
        my $verify = "smime -verify -CAfile $tmp.$alg.crt -out $tmp.out";

        ok(run("$sign -out $tmp.smime"), "$alg: sign with the default digest")
            or diag(output());
        # S/MIME text: the lines end with CRLF
        ok(run("$verify -in $tmp.smime") && read_text("$tmp.out") =~ s/\r//gr eq $text, "$alg: verify")
            or diag(output());
        ok(run("$sign -md $md -binary -nodetach -outform DER -out $tmp.p7"), "$alg: sign with $md")
            or diag(output());
        ok(run("$verify -inform DER -in $tmp.p7"), "$alg: verify, $md") or diag(output());

        # The text in the message is changed
        my $p7 = read_text("$tmp.p7");
        substr($p7, index($p7, "The text"), 1) ^= "\1";
        write_file("$tmp.p7", $p7);
        ok(!run("$verify -inform DER -in $tmp.p7"), "$alg: changed text");
    }
};

# Key transport of GOST 28147-89 (RFC 4490 4.2) in PKCS#7 EnvelopedData:
# keyEncryptionAlgorithm is the OID of the key with its parameters, written
# by the ameth of the engine or, with the provider, from the
# "key-enc-algorithm-id" parameter (patch openssl-pkcs7-provider-sign).
subtest 'PKCS#7 encryption (smime -encrypt)' => sub {
    plan(@keys * 4);
    foreach my $key (@keys) {
        my ($alg, undef, undef, undef, $key_oid) = @$key;

        ok(run("smime -encrypt -binary -gost89 -in $tmp.txt -out $tmp.enc $tmp.$alg.crt"),
            "$alg: encrypt") or diag(output());
        run("smime -pk7out -in $tmp.enc -out $tmp.p7");
        my $print = `$openssl_bin pkcs7 -print -in $tmp.p7 2>$null`;
        my ($oid) = $print =~ /key_enc_algor:\s*algorithm:[^\n]*\(([\d.]+)\)/s;
        is($oid // '', $key_oid, "$alg: keyEncryptionAlgorithm is the OID of the key");
        ok(run("smime -decrypt -binary -in $tmp.enc -recip $tmp.$alg.crt"
            . " -inkey $tmp.$alg.key -out $tmp.dec") && read_file("$tmp.dec") eq $text,
            "$alg: decrypt") or diag(output());
        ok(run("smime -decrypt -binary -in $tmp.enc -inkey $tmp.$alg.key -out $tmp.dec")
            && read_file("$tmp.dec") eq $text, "$alg: decrypt without the certificate")
            or diag(output());
    }
};

subtest 'CMS with the default digest of the key' => sub {
    plan(@keys * 2);
    foreach my $key (@keys) {
        my ($alg, undef, $md, $oid) = @$key;
        ok(run("cms -sign -nodetach -binary -in $tmp.txt -signer $tmp.$alg.crt"
               . " -inkey $tmp.$alg.key -outform DER -out $tmp.cms")
           && run("cms -verify -inform DER -in $tmp.cms -CAfile $tmp.$alg.crt -out $null"),
           "$alg: sign and verify") or diag(output());
        is(signer_digest("$tmp.cms"), $oid, "$alg: the digest is $md");
    }
};

subtest 'time stamps (ts)' => sub {
    plan(@keys * 5);
    foreach my $key (@keys) {
        my ($alg, undef, $md) = @$key;
        write_file("$tmp.serial", "01\n");
        write_file("$tmp.cnf", <<"END");
[tsa]
default_tsa = tsa1
[tsa1]
serial = $tmp.serial
signer_cert = $tmp.$alg.tsa.crt
signer_key = $tmp.$alg.key
signer_digest = $md
default_policy = 1.2.3.4
digests = md_gost12_256, md_gost12_512, md_gost94, sha256
ess_cert_id_alg = md_gost12_256
accuracy = secs:1
END
        ok(run("ts -query -data $tmp.txt -md_gost12_512 -cert -out $tmp.tsq"),
           "$alg: query with md_gost12_512") or diag(output());
        ok(run("ts -reply -config $tmp.cnf -queryfile $tmp.tsq -out $tmp.tsr"),
           "$alg: reply") or diag(output());
        ok(run("ts -reply -in $tmp.tsr -text") && output() =~ /Status: Granted/,
           "$alg: granted") or diag(output());
        ok(run("ts -verify -data $tmp.txt -in $tmp.tsr -CAfile $tmp.$alg.tsa.crt"),
           "$alg: verify") or diag(output());
        write_file("$tmp.other", "other\n");
        ok(!run("ts -verify -data $tmp.other -in $tmp.tsr -CAfile $tmp.$alg.tsa.crt"),
           "$alg: other data");
    }
};

sub read_text {
    my ($name) = @_;
    open my $f, "<:raw", $name or return '';
    local $/;
    return <$f> // '';
}

done_testing;
