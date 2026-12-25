#!/usr/bin/perl
#
# Control examples of the standards, checked with the openssl command.
#
# The C tests check the same algorithms through EVP and the functions of
# the library; here the values go the way the users of the command see.
#
use Test2::V0;
my @valid_target = qw(engine provider);
my $target = $ARGV[0] // '';

unless (grep { $_ eq $target } @valid_target) {
    skip_all("Unknown test mode '$target' - expected one of @valid_target");
}
plan(17);
use Cwd 'abs_path';
use File::Basename 'dirname';
use File::Spec;
use MIME::Base64 'decode_base64';
use FindBin;
use lib "$FindBin::Bin";
use Utils;

my $openssl_bin = $ENV{OPENSSL_PROGRAM} || "openssl";
my $engine=$ENV{'ENGINE_NAME'}||"gost";
my $provider=$ENV{'PROVIDER_NAME'}||"gostprov";

# Names of the temporary files: other tests run in the same directory
my $tmp = "standards-$target";

my $F;

open $F,">","$tmp.cnf";
if ($target eq 'engine') {
    print $F <<EOCFG;
openssl_conf = openssl_def
[openssl_def]
engines = engines
[engines]
${engine} = gost_conf
[gost_conf]
default_algorithms = ALL
EOCFG
}
elsif ($target eq 'provider') {
    print $F <<EOCFG;
openssl_conf = openssl_def
[openssl_def]
providers = providers
[providers]
${provider} = provider_conf
default = provider_conf
[provider_conf]
activate = 1
EOCFG
}
close $F;
$ENV{'OPENSSL_CONF'}=abs_path("$tmp.cnf");

sub write_file {
    my ($name, $data) = @_;
    open my $f, ">:raw", $name or die "$name: $!";
    print $f $data;
    close $f;
}

# Runs the command and returns its output. The exit code is checked too: an
# error after the output, such as a memory leak found by a sanitizer, changes
# only the exit code. The last test looks at the list of these errors
my @failed_commands;
sub run {
    my ($cmd, $expected_rc) = @_;
    # As bytes: backticks read a pipe in text mode on Windows, which changes
    # CR LF in binary output
    my $out = '';
    if (open(my $p, '-|', $cmd)) {
        binmode $p;
        local $/;
        $out = <$p> // '';
        close $p;
    }
    my $rc = $? & 127 ? "signal " . ($? & 127) : $? >> 8;
    push @failed_commands, "exit code $rc: $cmd" if $rc ne ($expected_rc // 0);
    return $out;
}

# The text output of the command, with the line ends of Windows (CR LF of the
# text mode of openssl) made LF
sub run_text {
    (my $out = run(@_)) =~ s/\r\n/\n/g;
    return $out;
}

# Runs the command and compares its binary output with the hex value
sub is_output {
    my ($cmd, $expected, $name) = @_;
    my $out = unpack("H*", run($cmd));
    unless (is($out, $expected, $name)) {
        diag("Command was: $cmd");
    }
}

# Runs the command and looks for the text in its output
sub like_output {
    my ($cmd, $expected, $name, $expected_rc) = @_;
    unless (like(run_text("$cmd 2>&1", $expected_rc), $expected, $name)) {
        diag("Command was: $cmd");
    }
}

# The pkeyutl option for the UKM: a string control of the engine, a
# parameter of the provider
sub ukm_opt {
    my ($ukm) = @_;
    return "-pkeyopt " . ($target eq 'engine' ? 'ukmhex' : 'hexkdf-ukm') . ":$ukm";
}

# The commands below read $tmp.dat
sub enc_cmd {
    my ($alg, $key, $iv) = @_;
    return "$openssl_bin enc -e -nopad -$alg -K $key" . (defined $iv ? " -iv $iv" : "") . " -in $tmp.dat";
}

sub mac_cmd {
    my ($alg, $key) = @_;
    return $target eq 'engine'
        ? "$openssl_bin dgst -binary -mac $alg -macopt hexkey:$key $tmp.dat"
        : "$openssl_bin mac -binary -macopt hexkey:$key -in $tmp.dat $alg";
}

sub hmac_cmd {
    my ($md, $key) = @_;
    return "$openssl_bin dgst -binary -$md -mac hmac -macopt hexkey:$key $tmp.dat";
}

# KDF_GOSTR3411_2012_256 of RFC 7836 4.5: one HMAC
sub kdf_gostr {
    my ($key, $label, $seed) = @_;
    write_file("$tmp.dat", "\x01$label\0$seed\x01\x00");
    return unpack("H*", run(hmac_cmd('md_gost12_256', $key)));
}

# TLSTREE: the constants C_1, C_2, C_3 of RFC 9189 8.1 and RFC 9367 4.1.2
my %tlstree_const = (
    'magma-ctr-omac'      => [ 'ffffffc000000000', 'fffffffffe000000', 'fffffffffffff000' ],
    'kuznyechik-ctr-omac' => [ 'ffffffff00000000', 'fffffffffff80000', 'ffffffffffffffc0' ],
    'magma-mgm-l'         => [ 'ffe0000000000000', 'ffffffffc0000000', 'ffffffffffffff80' ],
    'kuznyechik-mgm-s'    => [ 'ffffffffe0000000', 'ffffffffffff0000', 'fffffffffffffff8' ],
);

# Returns the keys of the three levels, the last one is the key of the
# record. The sequence number is 8 bytes in hex
sub tlstree {
    my ($suite, $key, $seq) = @_;
    my @keys;
    foreach my $level (1 .. 3) {
        my $seed = pack("H*", $seq) & pack("H*", $tlstree_const{$suite}[$level - 1]);
        $key = kdf_gostr($key, "level$level", $seed);
        push @keys, $key;
    }
    return @keys;
}

# CryptoPro KEK diversification, RFC 4357 6.5
sub cp_divers {
    my ($key, $ukm) = @_;
    foreach my $byte (unpack("C8", pack("H*", $ukm))) {
        my @k = unpack("V8", pack("H*", $key));
        my @sum = (0, 0);
        foreach my $j (0 .. 7) {
            # the words with the bit set go to the first sum
            my $n = $byte >> $j & 1 ? 0 : 1;
            $sum[$n] = ($sum[$n] + $k[$j]) % 2 ** 32;
        }
        write_file("$tmp.dat", pack("H*", $key));
        $key = unpack("H*", run(enc_cmd('gost89', $key, unpack("H*", pack("V2", @sum)))));
    }
    return $key;
}

# 1. Block ciphers: RFC 7801, RFC 8891 and GOST R 34.13-2015 appendix A
my $kuznyechik_key = '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef';
my $kuznyechik_data = '1122334455667700ffeeddccbbaa9988' . '00112233445566778899aabbcceeff0a' .
                      '112233445566778899aabbcceeff0a00' . '2233445566778899aabbcceeff0a0011';
my $magma_key = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
my $magma_data = '92def06b3c130a59' . 'db54c704f8189d20' . '4a98fb2e67a8024c' . '8912409b17b57e41';

subtest 'block ciphers' => sub {
    # [ name, algorithm, key, IV, plaintext, ciphertext ]
    my @tests = (
        [ 'RFC 7801 5.5, GOST R 34.13-2015 A.1.1', 'kuznyechik-ecb', $kuznyechik_key, undef, $kuznyechik_data,
          '7f679d90bebc24305a468d42b9d4edcd' . 'b429912c6e0032f9285452d76718d08b' .
          'f0ca33549d247ceef3f5a5313bd4b157' . 'd0b09ccde830b9eb3a02c4c5aa8ada98' ],
        [ 'GOST R 34.13-2015 A.1.2', 'kuznyechik-ctr', $kuznyechik_key, '1234567890abcef0', $kuznyechik_data,
          'f195d8bec10ed1dbd57b5fa240bda1b8' . '85eee733f6a13e5df33ce4b33c45dee4' .
          'a5eae88be6356ed3d5e877f13564a3a5' . 'cb91fab1f20cbab6d1c6d15820bdba73' ],
        [ 'RFC 8891 A.4', 'magma-ecb', $magma_key, undef, 'fedcba9876543210', '4ee901e5c2d8ca3d' ],
        [ 'GOST R 34.13-2015 A.2.1', 'magma-ecb', $magma_key, undef, $magma_data,
          '2b073f0494f372a0' . 'de70e715d3556e48' . '11d8d9e9eacfbc1e' . '7c68260996c67efb' ],
        [ 'GOST R 34.13-2015 A.2.2', 'magma-ctr', $magma_key, '12345678', $magma_data,
          '4e98110c97b7b93c' . '3e250d93d6e85d69' . '136d868807b2dbef' . '568eb680ab52a12d' ],
    );
    plan(2 * scalar(@tests));

    foreach my $test (@tests) {
        my ($name, $alg, $key, $iv, $plain, $cipher) = @$test;
        write_file("$tmp.dat", pack("H*", $plain));
        is_output(enc_cmd($alg, $key, $iv), $cipher, "$name: $alg encrypt");
        write_file("$tmp.dat", pack("H*", $cipher));
        is_output(enc_cmd($alg, $key, $iv) =~ s/ -e / -d /r, $plain, "$name: $alg decrypt");
    }
};

# The examples of the modes with feedback have an IV of two blocks or more (m
# is larger than n), OpenSSL has an IV of one block. A block depends then only
# on the block m/n positions before it: the message is several independent
# ones, each with a block of the IV and every (m/n)th block of the data.
sub enc_chains {
    my ($cmd, $block, $iv, $data) = @_;
    my @iv = unpack("(H" . 2 * $block . ")*", pack("H*", $iv));
    my @data = unpack("(H" . 2 * $block . ")*", pack("H*", $data));
    foreach my $chain (0 .. $#iv) {
        my @pos = grep { $_ % @iv == $chain } 0 .. $#data;
        write_file("$tmp.dat", pack("H*", join('', @data[@pos])));
        @data[@pos] = unpack("(H" . 2 * $block . ")*", run($cmd->($iv[$chain])));
    }
    return join('', @data);
}

# Reverses the bytes of every block
sub reverse_blocks {
    my ($block, $hex) = @_;
    return join('', map { unpack("H*", reverse($_)) } unpack("(a$block)*", pack("H*", $hex)));
}

subtest 'block ciphers with feedback' => sub {
    my $kuznyechik_iv = '1234567890abcef0a1b2c3d4e5f00112' . '23344556677889901213141516171819';
    # [ name, algorithm, ciphertext ]
    my @kuznyechik = (
        [ 'A.1.3', 'kuznyechik-ofb',
          '81800a59b1842b24ff1f795e897abd95' . 'ed5b47a7048cfab48fb521369d9326bf' .
          '66a257ac3ca0b8b1c80fe7fc10288a13' . '203ebbc066138660a0292243f6903150' ],
        [ 'A.1.4', 'kuznyechik-cbc',
          '689972d4a085fa4d90e52e3d6d7dcc27' . '2826e661b478eca6af1e8e448d5ea5ac' .
          'fe7babf1e91999e85640e8b0f49d90d0' . '167688065a895c631a2d9a1560b63970' ],
        [ 'A.1.5', 'kuznyechik-cfb',
          '81800a59b1842b24ff1f795e897abd95' . 'ed5b47a7048cfab48fb521369d9326bf' .
          '79f2a8eb5cc68d38842d264e97a238b5' . '4ffebecd4e922de6c75bd9dd44fbf4d1' ],
    );
    # Magma with another mode, IV of three blocks
    my @magma_cbc = ('1234567890abcdef' . '234567890abcdef1' . '34567890abcdef12',
                     '96d1b05eea683919' . 'aff76129abb937b9' . '5058b4a1c4bc0019' . '20b78b1a7cd7e667');
    my $magma_iv = '1234567890abcdef' . '234567890abcdef1';
    my @magma = (
        [ 'A.2.3', 'magma-ofb',
          'db37e0e266903c83' . '0d46644c1f9a089c' . 'a0f83062430e327e' . 'c824efb8bd4fdb05' ],
        [ 'A.2.5', 'magma-cfb',
          'db37e0e266903c83' . '0d46644c1f9a089c' . '24bdd2035315d38b' . 'bcc0321421075505' ],
    );
    my @magma_cfb = ($magma_iv, $magma[1][2]);
    plan(2 * @kuznyechik + 2 * @magma + 4);

    foreach my $test (@kuznyechik) {
        my ($no, $alg, $cipher) = @$test;
        my $enc = sub { enc_cmd($alg, $kuznyechik_key, $_[0]) };
        my $dec = sub { $enc->(@_) =~ s/ -e / -d /r };
        is(enc_chains($enc, 16, $kuznyechik_iv, $kuznyechik_data), $cipher, "GOST R 34.13-2015 $no: $alg encrypt");
        is(enc_chains($dec, 16, $kuznyechik_iv, $cipher), $kuznyechik_data, "GOST R 34.13-2015 $no: $alg decrypt");
    }

    foreach my $test (@magma) {
        my ($no, $alg, $cipher) = @$test;
        my $enc = sub { enc_cmd($alg, $magma_key, $_[0]) };
        my $dec = sub { $enc->(@_) =~ s/ -e / -d /r };
        is(enc_chains($enc, 8, $magma_iv, $magma_data), $cipher, "GOST R 34.13-2015 $no: $alg encrypt");
        is(enc_chains($dec, 8, $magma_iv, $cipher), $magma_data, "GOST R 34.13-2015 $no: $alg decrypt");
    }

    my $enc = sub { enc_cmd('magma-cbc', $magma_key, $_[0]) };
    my $dec = sub { $enc->(@_) =~ s/ -e / -d /r };
    is(enc_chains($enc, 8, $magma_cbc[0], $magma_data), $magma_cbc[1], "GOST R 34.13-2015 A.2.4: magma-cbc encrypt");
    is(enc_chains($dec, 8, @magma_cbc), $magma_data, "GOST R 34.13-2015 A.2.4: magma-cbc decrypt");

    # The same with gost89: Magma is GOST 28147-89 with one set of S-boxes
    # and the other order of bytes, in the blocks and in the words of the key
    local $ENV{CRYPT_PARAMS} = 'id-tc26-gost-28147-param-Z';
    my $key = reverse_blocks(4, $magma_key);
    $enc = sub { enc_cmd('gost89', $key, $_[0]) };
    $dec = sub { $enc->(@_) =~ s/ -e / -d /r };
    my ($iv, $cipher) = map { reverse_blocks(8, $_) } @magma_cfb;
    my $plain = reverse_blocks(8, $magma_data);
    is(enc_chains($enc, 8, $iv, $plain), $cipher, "GOST R 34.13-2015 A.2.5: CFB of gost89 encrypt");
    is(enc_chains($dec, 8, $iv, $cipher), $plain, "GOST R 34.13-2015 A.2.5: CFB of gost89 decrypt");
};

# 2. MACs of GOST R 34.13-2015, which gives the first half of the block
subtest 'MAC' => sub {
    plan(2);
    write_file("$tmp.dat", pack("H*", $kuznyechik_data));
    is_output(mac_cmd('kuznyechik-mac', $kuznyechik_key), '336f4d296059fbe3' . '4ddeb35b37749c67',
        "GOST R 34.13-2015 A.1.6: kuznyechik-mac");
    write_file("$tmp.dat", pack("H*", $magma_data));
    is_output(mac_cmd('magma-mac', $magma_key), '154e7210' . '2030c5bb',
        "GOST R 34.13-2015 A.2.6: magma-mac");
};

# 3. RFC 7836 appendix B: HMAC and the functions made of it
subtest 'HMAC and PRF' => sub {
    plan(8);
    my $key = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

    write_file("$tmp.dat", pack("H*", '0126bdb87800af214341456563780100'));
    # the same value is the example 9, KDF_GOSTR3411_2012_256
    is_output(hmac_cmd('md_gost12_256', $key),
        'a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9',
        "RFC 7836 B.1: HMAC_GOSTR3411_2012_256");
    is_output(hmac_cmd('md_gost12_512', $key),
        'a59bab22ecae19c65fbde6e5f4e9f5d8549d31f037f9df9b905500e171923a77' .
        '3d5f1530f2ed7e964cb2eedc29e9ad2f3afe93b2814f79f5000ffc0366c251e6',
        "RFC 7836 B.2: HMAC_GOSTR3411_2012_512");

    # T1 | T2
    my $label_seed = '1122334455' . '18471d622dc655c4d2d2269691ca4a560b50aba663553af241f1ada882c9f29a';
    is_output("$openssl_bin pkeyutl -kdf TLS1-PRF -kdflen 64 -pkeyopt md:md_gost12_256 -pkeyopt hexsecret:$key -pkeyopt hexseed:$label_seed",
        'ff09664a44745865944f839ebb48965f1544ff1cc8e8f16f247ee5f8a9ebe97f' .
        'c4e3c7900e46cad3db6a01643063040ec67fc0fd5cd9f90465235237bdff2c02',
        "RFC 7836 B.3: PRF_TLS_GOSTR3411_2012_256");
    is_output("$openssl_bin pkeyutl -kdf TLS1-PRF -kdflen 128 -pkeyopt md:md_gost12_512 -pkeyopt hexsecret:$key -pkeyopt hexseed:$label_seed",
        'f35187a3dc9655113a0e84d06fd7526c5fc1fbdec1a0e4673dd6d79d0b920e65' .
        'ad1bc47bb083b3851cb7cd8e7e6a911a626cf02b29e9e4a58ed766a449a7296d' .
        'e61a7a26c4d1caeecfd80cca65c71f0f88c1f822c0e8c0ad949d03fee139579f' .
        '72ba0c3d32c5f954f1cccd54081fc7440278cba1fe7b7a17a986fdff5bd15d1f',
        "RFC 7836 B.4: PRF_TLS_GOSTR3411_2012_512");

    # PRF_IPSEC_PRFPLUS: T1 = HMAC(K, S | 01), T2 = HMAC(K, T1 | S | 02)
    $key = 'c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221';
    my $s = '0126bdb878001d80603c8544c7270100';
    foreach my $test ([ 5, 'md_gost12_256',
                        '2de5ee84e13d7be53616673913370ab054c074b79b69a8a84682a9f04fecd587',
                        '29f60dda457bf219aa2ef95d7a59be954de008f4a50d504dbdb690be68060153' ],
                      [ 6, 'md_gost12_512',
                        '5da67143a5f12a6d6e4742596f39243fcc615745915b32591006ff78a20863d5' .
                        'f88e4afc17fbbe70b9509573db005e9626369846cb861999716c165dd06a1585',
                        '4834495a43746cb53f0aba3bc46ebcf8773ca64ad343c122ee2a577557038157' .
                        'ee9c388d96ef71d58be5c1efa1afa95ebe83e39d00e19a5d03dcd60a01bca8e3' ]) {
        my ($no, $md, $t1, $t2) = @$test;
        write_file("$tmp.dat", pack("H*", $s . '01'));
        is_output(hmac_cmd($md, $key), $t1, "RFC 7836 B.$no: PRF_IPSEC_PRFPLUS with $md, T1");
        write_file("$tmp.dat", pack("H*", $t1 . $s . '02'));
        is_output(hmac_cmd($md, $key), $t2, "RFC 7836 B.$no: PRF_IPSEC_PRFPLUS with $md, T2");
    }
};

# The KDFs of RFC 7836 4.4 and 4.5 as KDFs of the provider (openssl kdf)
subtest 'KDF' => sub {
    my $key = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    my $label = '26bdb878';
    my $seed = 'af21434145656378';
    my $b9 = 'a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9';
    my $b10 = '22b6837845c6bef65ea71672b2658310' . '86d3c76aebe6dae91cad51d83f79d16b' .
              '074c9330599d7f8d712fca54392f4ddd' . 'e93751206b3584c8f43f9e6dc51531f9';

    # The engine has no KDFs: the examples from their definition, made of
    # HMAC_GOSTR3411_2012_256 (RFC 7836 4.4, 4.5)
    if ($target eq 'engine') {
        plan(2);
        my $hmac = sub {
            my ($i, $l) = @_;
            write_file("$tmp.dat", pack("H*", $i . $label . '00' . $seed . $l));
            return unpack("H*", run(hmac_cmd('md_gost12_256', $key)));
        };
        is($hmac->('01', '0100'), $b9, "RFC 7836 B.9: KDF_GOSTR3411_2012_256 of HMAC");
        is($hmac->('01', '0200') . $hmac->('02', '0200'), $b10,
           "RFC 7836 B.10: KDF_TREE_GOSTR3411_2012_256 of HMAC, R = 1, L = 512");
        return;
    }
    plan(6);
    my $kdf = sub {
        my ($alg, $len, @opts) = @_;
        my $out = run("$openssl_bin kdf -binary -keylen $len -kdfopt hexkey:$key"
                      . " -kdfopt hexlabel:$label -kdfopt hexseed:$seed"
                      . join('', map { " -kdfopt $_" } @opts) . " $alg");
        return unpack("H*", $out);
    };

    is($kdf->('KDF_GOSTR3411_2012_256', 32), $b9,
       "RFC 7836 B.9: KDF_GOSTR3411_2012_256");
    is($kdf->('KDF_TREE_GOSTR3411_2012_256', 64), $b10,
       "RFC 7836 B.10: KDF_TREE_GOSTR3411_2012_256, R = 1, L = 512");
    is($kdf->('KDF_TREE_GOSTR3411_2012_256', 32),
       $kdf->('KDF_GOSTR3411_2012_256', 32), "KDF_TREE with R = 1, L = 256 is KDF_GOSTR3411_2012_256");

    # Other R and L than in the RFC: made of HMAC_GOSTR3411_2012_256 (B.1)
    foreach my $test ([ 2, 40 ], [ 3, 33 ], [ 4, 100 ]) {
        my ($r, $len) = @$test;
        my $l = sprintf("%x", $len * 8);
        $l = (length($l) % 2 ? '0' : '') . $l;
        my $expected = '';
        for (my $i = 1; length($expected) < 2 * $len; $i++) {
            write_file("$tmp.dat", pack("H*", sprintf("%0" . 2 * $r . "x", $i)
                                        . $label . '00' . $seed . $l));
            $expected .= unpack("H*", run(hmac_cmd('md_gost12_256', $key)));
        }
        is($kdf->('KDF_TREE_GOSTR3411_2012_256', $len, 'r:' . 8 * $r),
           substr($expected, 0, 2 * $len), "KDF_TREE_GOSTR3411_2012_256, R = $r, L = " . 8 * $len);
    }
};

# 4. Keys of the records: TLSTREE, RFC 9189 A.1.1
subtest 'TLSTREE' => sub {
    plan(14);
    my $root = '00112233445566778899aabbcceeff0a' . '112233445566778899aabbcceeff0a00';
    my $level_1 = 'f35589f09bf801b1ca114273b95fd6c1392e78f9fb814da05a7cca089ec86542';
    my $level_2 = '5137d5c4a6e6be42c440d10a95eea07f089e740d3890eb52652c0cb93f207bb4';
    # [ cipher, sequence number, keys of the levels 1, 2 and 3 ]
    # The numbers are on both sides of every change of the keys
    my @tests = (
        [ 'magma', '0000000000000000', # 0
          $level_1, $level_2,
          '19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d' ],
        [ 'magma', '0000000000000fff', # 4095
          $level_1, $level_2,
          '19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d' ],
        [ 'magma', '0000000000001000', # 4096
          $level_1, $level_2,
          'fb30ee53cfcf89d748fc0c72ef160b8b53cbbbfd031282b026214ab2e07758ff' ],
        [ 'magma', '0000000001ffffff', # 33554431
          $level_1, $level_2,
          'b85b36dc2282326bc035c572dc93f18d83aa0174f394209a513bb374dc0935ae' ],
        [ 'magma', '0000000002000000', # 33554432
          $level_1, '3fea5938da2bf8ddc47ec1dc556189667902be420df4c37daf21753bcb1dc7f3',
          '0fd7c09efdf8e81573eeccf86e4b95e3af7f34dab1177cfd7db97b6da906408a' ],
        [ 'magma', '0000003fffffffff', # 274877906943
          $level_1, 'abf3a537983a1b9840066de68a49bf25977ee5c3f52d333e3c220f1d15c50893',
          '480f9972baf25d4c369a96af91bca4553f79d8f0c5618b19fd44cfdc57fa3733' ],
        [ 'magma', '0000004000000000', # 274877906944
          '15600d9e8fa68554cf152dc74fbc425117b03e0976bb28ea9824c3b70f28cbd8',
          '6cc28eb0932472125c7ad3f80973b3c8c4137da573bc171a24edd4a371f1f873',
          '2528c1c6a8f0927bf2be27bb78d27f2146d65593b0c7173a06cb9d88df923265' ],
        [ 'kuznyechik', '0000000000000000', # 0
          $level_1, $level_2,
          '19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d' ],
        [ 'kuznyechik', '000000000000003f', # 63
          $level_1, $level_2,
          '19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d' ],
        [ 'kuznyechik', '0000000000000040', # 64
          $level_1, $level_2,
          'aebe1ef418713bf044b9fcd9e572d437fb38b5d829567a6f7918396d9f4e096b' ],
        [ 'kuznyechik', '000000000007ffff', # 524287
          $level_1, $level_2,
          '6f18d4003ea2cb30f5fec193a234f07d7c4394987f50758de22b220d8a105106' ],
        [ 'kuznyechik', '0000000000080000', # 524288
          $level_1, 'f659eb85eebd2a8dcc1bb3f7c60057ff6d33b60f7465dd42b5112cf3a6b1ab66',
          'e54b16415b3b663e780b062d24f736c4495463c3a891e1fa46f7ae99fff9f378' ],
        [ 'kuznyechik', '00000000ffffffff', # 4294967295
          $level_1, 'f4bc101abb68862a8ce31ea00ddfa7feb82910f124f4b1e29ea83be006c2268d',
          'cf600904c71e7b88a49ac8e245774b3dbeedfb81de9a0e2f4e46c35607bc2f04' ],
        [ 'kuznyechik', '0000000100000000', # 4294967296
          '55cc95e0d1fb5485af8ef69acd72b232797cd2e85d86cdfd1de55bd1fa143778',
          '721691e101c42896a640ae183fbb445b76379c57e1fd8a7d49a623e4238c0e1d',
          '16180b24645400b836143837d86aac93952ae3eb8244d5ec2ab02cff30781138' ],
    );
    foreach my $test (@tests) {
        my ($cipher, $seq, @keys) = @$test;
        is([ tlstree("$cipher-ctr-omac", $root, $seq) ], \@keys, "RFC 9189 A.1.1: $cipher, record 0x$seq");
    }
};

# 5. TLS 1.2 records: RFC 9189 A.1.2 and A.2.1, all the data is zero
subtest 'TLS records' => sub {
    plan(3 * 6 + 5);
    my $enc_0 = '58afbe9a4c3198aaabaa2692c419f1797c9b92deb3cc7446b363577113f0fb56';
    my $mac_0 = '19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d';
    # [ cipher, sequence number, length, K_MAC, MAC, K_ENC, start and end of the encrypted data and MAC ]
    # The long records take several sections of ACPKM
    my @tests = (
        [ 'magma', 0, 7, $mac_0, 'f33eb6896fece286', $enc_0, '9b420da86faf367f051443', 'ce9c1072' ],
        [ 'magma', 4095, 1024, $mac_0, '58d3bb608fbc98b8', $enc_0,
          'b711438b16201f3c493395', '1059de412763a3e0999acdda77' ],
        [ 'magma', 4096, 2048, 'fb30ee53cfcf89d748fc0c72ef160b8b53cbbbfd031282b026214ab2e07758ff', '5055a26abe196381',
          'edf2fd02477160238309002d1d57df9fd2ed18d64566c76f4bf03d3abf7bbb1e',
          '9995260703471deda2e655', '4ef8c05aa890931b0186fd7ddf' ],
        [ 'kuznyechik', 0, 15, $mac_0, 'fd1719dd950837eb7c7bb8f500379981', $enc_0,
          '4d1a305236573bffc14e46', 'dcbe746db6c99a175a81c4711e2f84c392c5407c' ],
        [ 'kuznyechik', 63, 4096, $mac_0, '98462761d026244a2c0b7d1bcccbe7b0', $enc_0,
          '129351d26e140713a21b37', '97b6e2c61fa406d9b8ca36fd9fcd3aee2478f4d196' ],
        [ 'kuznyechik', 64, 8192, 'aebe1ef418713bf044b9fcd9e572d437fb38b5d829567a6f7918396d9f4e096b',
          'eac39787842b1dbd6080cc3fbfae5c2f', '64f55afc37a174d9533e708bcd14fa4aeec37bc0e32ba49901b4669e96a63d96',
          'e666bb98ac5b0f3931d855', 'adec0d7c0705348b5c556c4d5081691aa9ec36f8b5' ],
    );
    foreach my $test (@tests) {
        my ($cipher, $seq, $len, $mac_key, $mac, $enc_key, $start, $end) = @$test;
        my $name = "RFC 9189 A.1.2: $cipher, record $seq";
        write_file("$tmp.dat", pack("NN CCCn", 0, $seq, 0x17, 3, 3, $len) . "\0" x $len);
        is_output(mac_cmd("$cipher-mac", $mac_key), $mac, "$name, MAC");

        # IV_n is the sequence number: the IV of the connection is zero
        my $iv = $cipher eq 'magma' ? sprintf("%08x", $seq) : sprintf("%016x", $seq);
        write_file("$tmp.dat", "\0" x $len . pack("H*", $mac));
        my $cmd = enc_cmd("$cipher-ctr-acpkm", $enc_key, $iv);
        my $out = unpack("H*", run($cmd));
        unless (is(substr($out, 0, length($start)), $start, "$name, start")
                & is(substr($out, -length($end)), $end, "$name, end")) {
            diag("Command was: $cmd");
        }
    }

    # CNT_IMIT: the MAC and the key stream go on from record to record
    my $rec0 = pack("NN CCCn", 0, 0, 0x17, 3, 3, 7) . "\0" x 7;
    my $rec1 = pack("NN CCCn", 0, 1, 0x17, 3, 3, 2048) . "\0" x 2048;
    write_file("$tmp.dat", $rec0);
    is_output(mac_cmd('gost-mac-12', 'f' x 64), '300134a1', "RFC 9189 A.2.1: CNT_IMIT, record 0, MAC");
    write_file("$tmp.dat", $rec0 . $rec1);
    is_output(mac_cmd('gost-mac-12', 'f' x 64), 'f7c38b8a', "RFC 9189 A.2.1: CNT_IMIT, record 1, MAC");
    write_file("$tmp.dat", "\0" x 7 . pack("H*", '300134a1') . "\0" x 2048 . pack("H*", 'f7c38b8a'));
    my $out = run(enc_cmd('gost89-cnt-12', '0' x 64, '0' x 16));
    is(unpack("H*", substr($out, 0, 11)), '8671cdbf3c1aae0f624b04', "RFC 9189 A.2.1: CNT_IMIT, record 0");
    is(unpack("H*", substr($out, 11, 11)), 'cfaa0cb42fa5a47a133d73', "RFC 9189 A.2.1: CNT_IMIT, record 1, start");
    is(unpack("H*", substr($out, -8)), '1fad834596968447', "RFC 9189 A.2.1: CNT_IMIT, record 1, end");
};

# 6. Key agreement: VKO of RFC 7836 and KEG of RFC 9189
# HASH(r_c | r_s) of the handshakes in RFC 9189 A.1.3
my $keg_ukm = 'c3ef0428d4b7a1f4c5025f2e65dd2b2ea583aeefdb67c7f4214a6a298e99e325';
my %server_key = (
    # RFC 9189 A.1.3.1, id-GostR3410-2001-CryptoPro-A-ParamSet
    'magma' => '-----BEGIN PRIVATE KEY-----
MDwCAQAwFQYIKoUDBwEBAQEwCQYHKoUDAgIjAQQgTBQnBX91Zzl98o63KftjbR87
ChB7g+CurKjW31WDMF8=
-----END PRIVATE KEY-----
',
    # RFC 9189 A.1.3.2, id-tc26-gost-3410-2012-512-paramSetC
    'kuznyechik' => '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIDBEABLhlF1MYajlLPN+G/+33S
jcBfDWSuzKiJiS1aNu0FMEtkASZAi2+AeS3HPP2rx/utNFWi+Vls9qB5dAZwev0S
-----END PRIVATE KEY-----
',
    # RFC 9189 A.2.2, id-tc26-gost-3410-12-512-paramSetA
    'cnt' => '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIBBECLYEHtMFm9AzM4O2Zvzrmz
Jj2pnS22GNz+Y/sjbQHrNNRCtBTpDAgJBzM4wuc+AUs3TuiAE8UzVizLxKKvgx5f
-----END PRIVATE KEY-----
',
);

subtest 'key agreement' => sub {
    plan(8);
    # RFC 7836 B.7, B.8
    my %key = (
        'A' => [ '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIBBEDJkOzZcvzoTsTbAid49Q/K
xyb0Zwg4S41FgwSWLXFH+MLbQc7yLJCxAvKWhAT5ub5tR8eWktgYJrMrjaykPLZn
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAQOBhAAEgYCqsO2kq/8hII0YeZ+5
qFVmVLp4MHDroQy5q7JT7Fbc9dPMumGS5GTm5by23qE3eS8kMfbIl+sbPAzBQyex
rcCnkUYTowdONjrtsgTTjTVjlxvYdY6HjJ2xFANyG0gALThGH5JHLUDqkvmVjA/6
TJN1ZAG5f4n9vgteRuSkYxzbWg==
-----END PUBLIC KEY-----
' ],
        'B' => [ '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIBBEBIyFn3tvEVhYh8wF7G7xOQ
z+pzmxoYwNRmIpPvY7eeO4AUBwtEkYWQtLmWrP6k7fu7zMyMBu3Yv1vakqUTktDb
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAQOBhAAEgYAZL+GDuXE6B3JTxyyH
Nd4upCo9vGbqMXg4tl+jJSPNXvypdO2nyGP0lU0RR/Hyslw5X84cEpF16HbRMulO
1aZRBIg7QUybWS7E3ISCbwfQttkAbdoXbOSMOR4/l9EC4Du1mL8TKiKKRfcgGroI
/FJKLXfkOjYqsCKtQCj3W947eQ==
-----END PUBLIC KEY-----
' ],
    );
    my @vko = ( [ 7, 256, 'c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221' ],
                [ 8, 512, '79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa' .
                          '7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf' ] );
    # Ephemeral keys of the client and the export keys, RFC 9189 A.1.3
    my %keg = (
        'magma' => [ 'A.1.3.1', '-----BEGIN PUBLIC KEY-----
MFwwFQYIKoUDBwEBAQEwCQYHKoUDAgIjAQNDAARAkwfgmMFxiPHxR3/vuH+u8bvN
lWc7G4+XA6Ji0mNt86iH+BQf6sJaF8y1lgRh7Raw+LG+k1lDlaEOZIVEa13KNA==
-----END PUBLIC KEY-----
',
            '2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293' .
            '849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c' ],
        'kuznyechik' => [ 'A.1.3.2', '-----BEGIN PUBLIC KEY-----
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAwOBhAAEgYDGW9cFtoYBmLrUpw65
N7a0gITiYK33sQdKiRgoYsW//mSGKDVBMwsVD+SKc3yz5bsEPkoRNANabUebGJNR
vkHJvpp+KvwkYnb+TiNWhFKTsDF44uwAPKioFDJPFjULwKtTQYfehsdr4pqUCo2y
rXFkaqDJUv30ESBlSIE+ufdUoQ==
-----END PUBLIC KEY-----
',
            '7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f1' .
            '1f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24' ],
    );

    foreach my $who (sort keys %key) {
        write_file("$tmp-$who.prv", $key{$who}[0]);
        write_file("$tmp-$who.pub", $key{$who}[1]);
        my $pub = run("$openssl_bin pkey -in $tmp-$who.prv -noout -text_pub");
        is($pub, run("$openssl_bin pkey -pubin -in $tmp-$who.pub -noout -text_pub"), "RFC 7836 B.7: public key of $who");
    }
    foreach my $test (@vko) {
        my ($no, $bits, $kek) = @$test;
        foreach my $pair ([ 'A', 'B' ], [ 'B', 'A' ]) {
            my ($me, $peer) = @$pair;
            is_output("$openssl_bin pkeyutl -derive -inkey $tmp-$me.prv -peerkey $tmp-$peer.pub " . ukm_opt('1d80603c8544c727') . " -pkeyopt vko:$bits",
                $kek, "RFC 7836 B.$no: VKO_GOSTR3410_2012_$bits, $me");
        }
    }
    # A 32-byte UKM selects KEG
    foreach my $cipher (sort keys %keg) {
        my ($no, $pub, $keys) = @{$keg{$cipher}};
        write_file("$tmp.prv", $server_key{$cipher});
        write_file("$tmp.pub", $pub);
        is_output("$openssl_bin pkeyutl -derive -inkey $tmp.prv -peerkey $tmp.pub " . ukm_opt($keg_ukm),
            $keys, "RFC 9189 $no: KEG, export keys for $cipher");
    }
};

# 7. Key transport: the server side of ClientKeyExchange in RFC 9189
subtest 'key transport' => sub {
    plan(3);
    my $pms = 'a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d';
    # [ section, cipher, GostKeyTransport ]
    foreach my $test ([ 'A.1.3.1', 'magma',
        '3081920428d7f0f0422367867b25fa4233a954f58bde92e9c9bbfb8816c99f15' .
        'e6398722a0b2b7bfe8493e9a5c3066301f06082a85030701010101301306072a' .
        '85030202230106082a8503070101020203430004409307e098c17188f1f1477f' .
        'efb87faef1bbcd95673b1b8f9703a262d2636df3a887f8141feac25a17ccb596' .
        '0461ed16b0f8b1be93594395a10e6485446b5dca34' ],
                      [ 'A.1.3.2', 'kuznyechik',
        '3081df0430250d1b67a270ab04d3f65418e1d380b4cb945f0a3dca51500cf3a1' .
        'bef37f76c07341a9839ccf6cba7189da61eb67176c3081aa302106082a850307' .
        '01010102301506092a850307010201020306082a850307010102030381840004' .
        '8180c65bd705b6860198bad4a70eb937b6b48084e260adf7b1074a89182862c5' .
        'bffe6486283541330b150fe48a737cb3e5bb043e4a1134035a6d479b189351be' .
        '41c9be9a7e2afc246276fe4e2356845293b03178e2ec003ca8a814324f16350b' .
        'c0ab534187de86c76be29a940a8db2ad71646aa0c952fdf411206548813eb9f7' .
        '54a1' ]) {
        my ($no, $cipher, $body) = @$test;
        write_file("$tmp.dat", pack("H*", $body));
        write_file("$tmp.prv", $server_key{$cipher});
        is_output("$openssl_bin pkeyutl -decrypt -inkey $tmp.prv -in $tmp.dat -pkeyopt cipher:$cipher-ctr " . ukm_opt($keg_ukm),
            $pms, "RFC 9189 $no: premaster secret, $cipher");
    }
    # The contents of TLSGostKeyTransportBlob
    write_file("$tmp.dat", pack("H*",
        '3081ef30280420d622d167a5642e29525a295cb9f28f96f28b0efaa7d3a2bee1' .
        '49b01178c2dfd504044c933657a081c206092a8503070102050101a081aa3021' .
        '06082a85030701010102301506092a850307010201020106082a850307010102' .
        '0303818400048180fb4bf8ab9f71a7a662570c77c33961dd60fc3c159501b5d2' .
        '23b3b3a1b315a849dc7081a0ad59e5e5824822f6e86bef2afe5bd97f2d3be493' .
        'e437c7bc81b39c4bd0fb94012eaf7a0d64c422f7f5682dcf72683da527548aeb' .
        '2a5df67349d0dd426cabc51300dabf6120d2eb850d7db7770a96e4841cb5fcee' .
        'a546c89283f2ce950408fbf39d10e800af70'));
    write_file("$tmp.prv", $server_key{'cnt'});
    is_output("$openssl_bin pkeyutl -decrypt -inkey $tmp.prv -in $tmp.dat",
        'ce0dd6b6704212152be4695a7e89f64c8929a40dbf0a5a55c2ce002b06bab62f', "RFC 9189 A.2.2: premaster secret, GOST 28147-89");
};

# The client side of the key transport, step by step: the command makes a
# random ephemeral key, so the whole message cannot be compared
subtest 'key export' => sub {
    plan(2 + 4 + 2 * 2);

    # KDF_TREE_GOSTR3411_2012_256 with R = 1 and L = 512, the last step of KEG_256
    # [ name, key, label, seed, output ]
    foreach my $test ([ 'RFC 7836 B.10', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
                        '26bdb878', 'af21434145656378',
                        '22b6837845c6bef65ea71672b265831086d3c76aebe6dae91cad51d83f79d16b' .
                        '074c9330599d7f8d712fca54392f4ddde93751206b3584c8f43f9e6dc51531f9' ],
                      [ 'RFC 9189 A.1.3.1, export keys', '1e585490e865ffd18f18d7c0a04d0ee84f1a5d797cefada01b1e3b7fdb90e029',
                        unpack("H*", 'kdf tree'), substr($keg_ukm, 32, 16),
                        '2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293' .
                        '849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c' ]) {
        my ($name, $key, $label, $seed, $expected) = @$test;
        my $out = '';
        foreach my $i (1, 2) {
            write_file("$tmp.dat", pack("CH*", $i, $label . '00' . $seed . '0200'));
            $out .= unpack("H*", run(hmac_cmd('md_gost12_256', $key)));
        }
        is($out, $expected, "$name: KDF_TREE_GOSTR3411_2012_256");
    }

    # KExp15, RFC 9189 8.2.1: the MAC of IV | S, then S | MAC is encrypted
    my $pms = 'a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d';
    my $mac_key = '08090a0b0c0d0e0f0001020304050607101112131415161718191a1b1c1d1e1f';
    my $enc_key = '202122232425262728292a2b2c2d2e2f38393a3b3c3d3e3f3031323334353637';
    # [ name, cipher, key to export, K_Exp_MAC, K_Exp_ENC, IV, output ]
    foreach my $test ([ 'R 1323565.1.017-2018 B.1', 'magma', $kuznyechik_key, $mac_key, $enc_key, '67bed654',
                        'cfd5a12d5b81b6e1e99c916d07900c6ac12703fb3abded55567bf3742c899c75' .
                        '5dafe7b42e3a8bd9' ],
                      [ 'R 1323565.1.017-2018 B.2', 'kuznyechik', $kuznyechik_key, $mac_key, $enc_key, '0909472dd9f26be8',
                        'e36184e84e8d736ff36cc2e5ae065dc656b23c20f549b02fdff88e1f3f30d8c2' .
                        '9a53f3ca554dbad80de152b9a4625b32' ],
                      [ 'RFC 9189 A.1.3.1', 'magma', $pms,
                        '2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293',
                        '849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c',
                        substr($keg_ukm, 48, 8),
                        'd7f0f0422367867b25fa4233a954f58bde92e9c9bbfb8816c99f15e6398722a0' .
                        'b2b7bfe8493e9a5c' ],
                      [ 'RFC 9189 A.1.3.2', 'kuznyechik', $pms,
                        '7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f1',
                        '1f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24',
                        substr($keg_ukm, 48, 16),
                        '250d1b67a270ab04d3f65418e1d380b4cb945f0a3dca51500cf3a1bef37f76c0' .
                        '7341a9839ccf6cba7189da61eb67176c' ]) {
        my ($name, $cipher, $secret, $k_mac, $k_enc, $iv, $expected) = @$test;
        write_file("$tmp.dat", pack("H*", $iv . $secret));
        my $mac = run(mac_cmd("$cipher-mac", $k_mac));
        write_file("$tmp.dat", pack("H*", $secret) . $mac);
        is_output(enc_cmd("$cipher-ctr", $k_enc, $iv), $expected, "$name: KExp15, $cipher");
    }

    # KExp28147, RFC 9189 8.2.2. The IV of the MAC goes into the first block
    # of the data, and CBC of one block with the zero IV stands for ECB
    # K_EXP in A.2.2 is the result of VKO, before the last step of KEG_28147
    # [ name, K, IV, key to export, CEK_MAC, CEK_ENC ]
    foreach my $test ([ 'RFC 7836 B.11', 'a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9',
                        'af21434145656378', '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f',
                        'be33f052', 'd15547f8ee85121bc87d4b1027d26027ecc071bba6e72f3fec6f620f56834c5a' ],
                      [ 'RFC 9189 A.2.2', cp_divers('3fd999d1684a15cc9bdd5a35067af69817150022e09554ac791a60f161f55349', 'fbf39d10e800af70'),
                        'fbf39d10e800af70', 'ce0dd6b6704212152be4695a7e89f64c8929a40dbf0a5a55c2ce002b06bab62f',
                        '4c933657', 'd622d167a5642e29525a295cb9f28f96f28b0efaa7d3a2bee149b01178c2dfd5' ]) {
        my ($name, $key, $iv, $secret, $mac, $encrypted) = @$test;
        write_file("$tmp.dat", pack("H*", $secret) ^ pack("H*", $iv . '00' x 24));
        is_output(mac_cmd('gost-mac-12', $key), $mac, "$name: KExp28147, CEK_MAC");
        my $out = '';
        foreach my $block (unpack("(H16)4", pack("H*", $secret))) {
            write_file("$tmp.dat", pack("H*", $block));
            $out .= unpack("H*", run(enc_cmd('gost89-cbc', $key, '0' x 16)));
        }
        is($out, $encrypted, "$name: KExp28147, CEK_ENC");
    }
};

# The certificate of RFC 4491 4.2, also the recipient of RFC 4490
my $rfc4491_cert = '-----BEGIN CERTIFICATE-----
MIIB0DCCAX8CECv1xh7CEb0Xx9zUYma0LiEwCAYGKoUDAgIDMG0xHzAdBgNVBAMM
Fkdvc3RSMzQxMC0yMDAxIGV4YW1wbGUxEjAQBgNVBAoMCUNyeXB0b1BybzELMAkG
A1UEBhMCUlUxKTAnBgkqhkiG9w0BCQEWGkdvc3RSMzQxMC0yMDAxQGV4YW1wbGUu
Y29tMB4XDTA1MDgxNjE0MTgyMFoXDTE1MDgxNjE0MTgyMFowbTEfMB0GA1UEAwwW
R29zdFIzNDEwLTIwMDEgZXhhbXBsZTESMBAGA1UECgwJQ3J5cHRvUHJvMQswCQYD
VQQGEwJSVTEpMCcGCSqGSIb3DQEJARYaR29zdFIzNDEwLTIwMDFAZXhhbXBsZS5j
b20wYzAcBgYqhQMCAhMwEgYHKoUDAgIkAAYHKoUDAgIeAQNDAARAhJVodWACGkB1
CM0TjDGJLP3lBQN6Q1z0bSsP508yfleP68wWuZWIA9CafIWuD+SN6qa7flbHy7Df
D2a8yuoaYDAIBgYqhQMCAgMDQQA8L8kJRLcnqeyn1en7U23Sw6pkfEQu3u0xFkVP
vFQ/3cHeF26NG+xxtZPz3TaTVXdoiYkXYiD02rEx1bUcM97i
-----END CERTIFICATE-----
';

# 8. Signatures: RFC 9215 appendix D, RFC 4491 4.2 and RFC 7091 7
subtest 'signatures' => sub {
    # [ section, certificate request, certificate, CRL ]
    my @x509 = (
        [ 'D.1', '-----BEGIN CERTIFICATE REQUEST-----
MIHTMIGBAgEAMBIxEDAOBgNVBAMTB0V4YW1wbGUwZjAfBggqhQMHAQEBATATBgcq
hQMCAiMABggqhQMHAQECAgNDAARAC9hv5djbiWaPeJtOHbqFhcVQi0XsW1nYkG3b
cOJJK3/ad/+HGhD73ydm0pPF0WSvuzx7lzpByIXRHXDWibTxJqAAMAoGCCqFAwcB
AQMCA0EAaqqzjjXUqqUXlAMBeZEi2FVIT1efTLuW1jzf3zrMQypBqijS8asUgoDN
ntVv7aQZdAU1VKQnZ7g60EP9OdwEkw==
-----END CERTIFICATE REQUEST-----
',
'-----BEGIN CERTIFICATE-----
MIIBLTCB26ADAgECAgEKMAoGCCqFAwcBAQMCMBIxEDAOBgNVBAMTB0V4YW1wbGUw
IBcNMDEwMTAxMDAwMDAwWhgPMjA1MDEyMzEwMDAwMDBaMBIxEDAOBgNVBAMTB0V4
YW1wbGUwZjAfBggqhQMHAQEBATATBgcqhQMCAiMABggqhQMHAQECAgNDAARAC9hv
5djbiWaPeJtOHbqFhcVQi0XsW1nYkG3bcOJJK3/ad/+HGhD73ydm0pPF0WSvuzx7
lzpByIXRHXDWibTxJqMTMBEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhQMHAQEDAgNB
AE1T8BL+CBd2UH1Nm7gfAO/bTu/Uq4O6xLrPc1Fzz6gcQaoo0vGrFIKAzZ7Vb+2k
GXQFNVSkJ2e4OtBD/TncBJM=
-----END CERTIFICATE-----
',
'-----BEGIN X509 CRL-----
MIGSMEECAQEwCgYIKoUDBwEBAwIwEjEQMA4GA1UEAxMHRXhhbXBsZRcNMTQwMTAx
MDAwMDAwWhcNMTQwMTAyMDAwMDAwWjAKBggqhQMHAQEDAgNBAEK/OSoU0+vpV68+
RstQv19CIaADrT0XJ1PJSpw3ox0gQaoo0vGrFIKAzZ7Vb+2kGXQFNVSkJ2e4OtBD
/TncBJM=
-----END X509 CRL-----
' ],
        [ 'D.2', '-----BEGIN CERTIFICATE REQUEST-----
MIHKMHkCAQAwEjEQMA4GA1UEAxMHRXhhbXBsZTBeMBcGCCqFAwcBAQEBMAsGCSqF
AwcBAgEBAQNDAARAdCeV1L7ohN3yhQ/sA+o/rxhE4B2dpgtkUJOlXibfw5l49ZbP
TU0MbPHRiUPZRJPRa57AoW1RLS4SfMRpGmMY4qAAMAoGCCqFAwcBAQMCA0EAG9wq
Exdnm2YjL2PqFv98ZMyqua2FX8bhgJFmHbedSBIdDh2lvjR8bxtSVseurCAK1krH
em9bOg4Jcxjnrm7naQ==
-----END CERTIFICATE REQUEST-----
',
'-----BEGIN CERTIFICATE-----
MIIBJTCB06ADAgECAgEKMAoGCCqFAwcBAQMCMBIxEDAOBgNVBAMTB0V4YW1wbGUw
IBcNMDEwMTAxMDAwMDAwWhgPMjA1MDEyMzEwMDAwMDBaMBIxEDAOBgNVBAMTB0V4
YW1wbGUwXjAXBggqhQMHAQEBATALBgkqhQMHAQIBAQEDQwAEQHQnldS+6ITd8oUP
7APqP68YROAdnaYLZFCTpV4m38OZePWWz01NDGzx0YlD2UST0WuewKFtUS0uEnzE
aRpjGOKjEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoUDBwEBAwIDQQAUC02pEksJ
yw1c6Sjuh0JzoxASlJLsDik2njt5EkhXjB0OHaW+NHxvG1JWx66sIArWSsd6b1s6
DglzGOeubudp
-----END CERTIFICATE-----
',
'-----BEGIN X509 CRL-----
MIGSMEECAQEwCgYIKoUDBwEBAwIwEjEQMA4GA1UEAxMHRXhhbXBsZRcNMTQwMTAx
MDAwMDAwWhcNMTQwMTAyMDAwMDAwWjAKBggqhQMHAQEDAgNBABS9aAh8O5A8eqKL
B/6y571v4JY/VjJnNZ9c2Oq0UFmtHQ4dpb40fG8bUlbHrqwgCtZKx3pvWzoOCXMY
565u52k=
-----END X509 CRL-----
' ],
        [ 'D.3', '-----BEGIN CERTIFICATE REQUEST-----
MIIBTzCBvAIBADASMRAwDgYDVQQDEwdFeGFtcGxlMIGgMBcGCCqFAwcBAQECMAsG
CSqFAwcBAgECAAOBhAAEgYDh7zDVLGEz3dmdHVxBRVz3302LTJJbvGmvFDPRVlhR
Wt0hRoUMMlxbgcEzvmVaqMTUQOe5io1ZSHsMdpa8xV0R7L53NqnsNX/y/TmTH04R
TLjNo1knCsfw5/9D2UGUGeph/Sq3f12fY1I9O1CgT2PioM9Rt8E63CFWDwvUDMnH
N6AAMAoGCCqFAwcBAQMDA4GBAEM7HWzkClHx5XN+sWqixoOCmkBbnZEn4hJg/J1q
wF2HvyTibEUnilwhkqdbqUmTq9YHTn/xvwP9L1OXr6HZRVgvhvpgoIEJGiPdeV4e
PGie5RKjyC7g3MJkPHjuqPys01SSVYSGsg8cnsGXyQaZhQJgyTvLzZxcMxfhk0Th
c642
-----END CERTIFICATE REQUEST-----
',
'-----BEGIN CERTIFICATE-----
MIIBqjCCARagAwIBAgIBCzAKBggqhQMHAQEDAzASMRAwDgYDVQQDEwdFeGFtcGxl
MCAXDTAxMDEwMTAwMDAwMFoYDzIwNTAxMjMxMDAwMDAwWjASMRAwDgYDVQQDEwdF
eGFtcGxlMIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAAOBhAAEgYDh7zDVLGEz
3dmdHVxBRVz3302LTJJbvGmvFDPRVlhRWt0hRoUMMlxbgcEzvmVaqMTUQOe5io1Z
SHsMdpa8xV0R7L53NqnsNX/y/TmTH04RTLjNo1knCsfw5/9D2UGUGeph/Sq3f12f
Y1I9O1CgT2PioM9Rt8E63CFWDwvUDMnHN6MTMBEwDwYDVR0TAQH/BAUwAwEB/zAK
BggqhQMHAQEDAwOBgQBBVwPYkvGl8/aMQ1MYmn7iB7gLVjHvnUlSmk1rVCws+hWq
LqzxH0cP3n2VSFaQPDX9j5Ve8wDZXHdTSnJKDu5wL4b6YKCBCRoj3XleHjxonuUS
o8gu4NzCZDx47qj8rNNUklWEhrIPHJ7Bl8kGmYUCYMk7y82cXDMX4ZNE4XOuNg==
-----END CERTIFICATE-----
',
'-----BEGIN X509 CRL-----
MIHTMEECAQEwCgYIKoUDBwEBAwMwEjEQMA4GA1UEAxMHRXhhbXBsZRcNMTQwMTAx
MDAwMDAwWhcNMTQwMTAyMDAwMDAwWjAKBggqhQMHAQEDAwOBgQA6E/t67NtVYO72
E3z8XdZGkXMuv7NpCh/Ax+ik7uoIMH1kjU3AmGxGqHs/vkx69C6jQ1nHlZVMo5/z
q77ZBR9NL4b6YKCBCRoj3XleHjxonuUSo8gu4NzCZDx47qj8rNNUklWEhrIPHJ7B
l8kGmYUCYMk7y82cXDMX4ZNE4XOuNg==
-----END X509 CRL-----
' ],
    );
    plan(3 * scalar(@x509) + 3);

    foreach my $test (@x509) {
        my ($no, $req, $cert, $crl) = @$test;
        write_file("$tmp.req", $req);
        write_file("$tmp.crt", $cert);
        write_file("$tmp.crl", $crl);
        like_output("$openssl_bin req -noout -verify -in $tmp.req", qr/verify OK/, "RFC 9215 $no: certificate request");
        like_output("$openssl_bin verify -check_ss_sig -CAfile $tmp.crt $tmp.crt", qr/: OK$/m, "RFC 9215 $no: certificate");
        like_output("$openssl_bin crl -noout -CAfile $tmp.crt -in $tmp.crl", qr/verify OK/, "RFC 9215 $no: CRL");
    }

    write_file("$tmp.crt", $rfc4491_cert);
    like_output("$openssl_bin verify -no_check_time -check_ss_sig -CAfile $tmp.crt $tmp.crt", qr/: OK$/m,
        "RFC 4491 4.2: GOST R 34.10-2001 certificate");

    # The key of RFC 9215 D.1 is the key of the example in RFC 7091 (and
    # RFC 5832). e is a number there: its bytes go in the reverse order.
    write_file("$tmp.crt", $x509[0][2]);
    write_file("$tmp.pub", scalar(run("$openssl_bin x509 -noout -pubkey -in $tmp.crt")));
    write_file("$tmp.dat", scalar(reverse(pack("H*", '2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5'))));
    my $r = '41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493';
    my $s = '01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40';
    my $cmd = "$openssl_bin pkeyutl -verify -pubin -inkey $tmp.pub -sigfile $tmp.sig -in $tmp.dat";
    write_file("$tmp.sig", pack("H*", $s . $r));
    like_output($cmd, qr/Verified Successfully/, "RFC 7091 7.3: signature");
    write_file("$tmp.sig", pack("H*", $s =~ s/0$/1/r . $r));
    like_output($cmd, qr/Verification Failure/, "RFC 7091 7.3: changed signature is rejected", 1);
};

# 9. RFC 9189: the secrets and the first records of the handshakes
sub prf_cmd {
    my ($secret, $label, $seed, $len) = @_;
    return "$openssl_bin pkeyutl -kdf TLS1-PRF -kdflen $len -pkeyopt md:md_gost12_256" .
        " -pkeyopt hexsecret:$secret -pkeyopt hexseed:" . unpack("H*", $label) . $seed;
}

subtest 'TLS 1.2 handshakes' => sub {
    my @tests = (
        {
            name => 'A.1.3.1', cipher => 'magma',
            pms => 'a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d',
            # label and seed of the master secret
            ms_seed => [ 'extended master secret', '7e1f59d3649db60900ea4f8a585a657a9277b30450584cf54351198cdea30c49' ],
            ms => 'fdd27cb404ad4e4449684f7c5590e9e702ef4101933b5277a4a96df500b07cc3' .
                  '324fd8a6d907cbb03df3fb331f1c4d0c',
            r_c => '933ea21ec3802a561550ec78d6ed51ac2439d7e749c31bc3a3456165889684ca',
            r_s => '933ea21e49c31bc3a3456165889684caa5576ce7924a24f58113808dbd9ef856',
            key_block => 'dd4e1017e3091ffd8675658a780090093bbe69eca693315ca85be0a6143dc9f8' .
                         '1d64d023465f8bea17f812f8c2d8bfc0d9bbaba7b4dfd3a17ce0e13b2d6365f3' .
                         'fc8b3459cf54fe449a04076453730800751032559d07b6c4eac6754871bc978a' .
                         'b90e2aee987714bbd8f757aef784ff2447b3942eb43e2635731c4c2822d02d79' .
                         '2b6a813f93eda6fa',
            # HASH(HM) and verify_data of the Finished messages
            client => [ '7e1f59d3649db60900ea4f8a585a657a9277b30450584cf54351198cdea30c49',
                        'b461c5ad25ea1e62b370bd1f1bcb1691fcccba378bbc1343be54b38df553b7a5' ],
            server => [ 'dbd7d893824aedfdd5fb7b754b47e1e6afe077dae6d113634207c7ee0fc6f3b1',
                        '4539ec8d0af7b1a62041ab434a437771d34c4719d86ebbfd0f28c3e953550cd0' ],
            # content type, plaintext and fragment of the records 0, 1, 2
            client_records => [
                [ 22, '14000020b461c5ad25ea1e62b370bd1f1bcb1691fcccba378bbc1343be54b38df553b7a5',
                  '0c630271d4da39dd8d6bd040302d9b8f33d5f7b967eed155f7d65592892c03c7' .
                  '885c249b1225b184ab4d5dbf' ],
                [ 23, '0000000000000000000000000000000000000000000000000000000000000000',
                  '38807b6e5e0c3f4f7e0dbf7758031bf07f100c4b63adbc75f49bcbf428572d37' .
                  '7caed097336db203' ],
                [ 21, '0100',
                  '4f2a0807a0374e28c632' ],
            ],
            server_records => [
                [ 22, '140000204539ec8d0af7b1a62041ab434a437771d34c4719d86ebbfd0f28c3e953550cd0',
                  'e6a94a4bf70886566a2316811e57b483bb1e47950a1ff820a80dca77a4df9954' .
                  '2dab6953f3ed03d95cca4748' ],
                [ 23, 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
                  '05b869e5c979c3b9d4837b8e39d9bbee1bbd0052d3d48340d0cde082b33bc07f' .
                  '4e742d1113249ad8' ],
                [ 21, '0100',
                  '999468b49ac5b0de512c' ],
            ],
        },
        {
            name => 'A.1.3.2', cipher => 'kuznyechik',
            pms => 'a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d',
            # label and seed of the master secret
            ms_seed => [ 'extended master secret', '9d640dd8b2546b8705cc3e67f3bb832f892a5bd5d45ca044850114c2e6560269' ],
            ms => 'e31817b0ec7f3bc94a8bc45f8912dec5712a7a34785631c04bae8143ee1790b4' .
                  'c9d3680f6c9de1707458c875624db6ed',
            r_c => '933ea21ec3802a561550ec78d6ed51ac2439d7e749c31bc3a3456165889684ca',
            r_s => '933ea21e49c31bc3a3456165889684caa5576ce7924a24f58113808dbd9ef856',
            key_block => '50525d334ef7006c1dedb8b808ea03cccf1fcb3d3365f972e17c7c314edd9790' .
                         '6c7435220aa1b0c6de6a1b0fac29b6179eb323866225e07f304ca1d127758629' .
                         '7b97205d7a08c2cd7f603c094675e6c4cc15f2840d9aec63f02aff51dbd574d2' .
                         '766c772b832fce58cb4de5498877a67aa45140b2ed526e61650a281b325635bc' .
                         'cb8ef94c5bdf5b9f4748b95bf1b0e0bf',
            # HASH(HM) and verify_data of the Finished messages
            client => [ 'c9a480da296cdd123e9aeb26888b8619ea6778b723faa8b2dc706acba5abaf11',
                        '987c13e6fa16f3d510ae8300235872273290094c8fc7b5f0c7d747c42735f8f1' ],
            server => [ '4a414cad20f846d8f5d1052610a59ded6d2b1bb2a89e135101fc9e49eda80fb4',
                        '1e937da477ee1f230a41d6e9d41446b7f21ca1b2e2324a552d52b3255eb43ddf' ],
            # content type, plaintext and fragment of the records 0, 1, 2
            client_records => [
                [ 22, '14000020987c13e6fa16f3d510ae8300235872273290094c8fc7b5f0c7d747c42735f8f1',
                  '4dc53d655edfd1843af69adbde989c0b1f0c0a1a0fd1b3f458029d8f9989fbf9' .
                  '6c5c42971063a9b70714f412e4f6280f7c21601b' ],
                [ 23, '0000000000000000000000000000000000000000000000000000000000000000',
                  'f14f06fb8557408846080690e7a5525d1c6e9c901d24025486ab79728bf63d06' .
                  '5c09c27233006d65cff0b5ba87504969' ],
                [ 21, '0100',
                  'e530c164642a078cef528cb465e9da7ead4d' ],
            ],
            server_records => [
                [ 22, '140000201e937da477ee1f230a41d6e9d41446b7f21ca1b2e2324a552d52b3255eb43ddf',
                  'f9887c3654b6ccc6ae7d7b18a46c663f3d1daf30c9a853a9871077fdd5ca063b' .
                  '2c81bcc9d59fa6e3f5fad9b2599bb586854a2d76' ],
                [ 23, 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
                  '1561e52a8b6db258746ffe18f3cdcb111d0173af2e5c13741c99bff13b47cd32' .
                  'b3ced856a9506e706a2340d5841ab114' ],
                [ 21, '0100',
                  'eb62e5ab78bf2a4b678920a11027ec430c3f' ],
            ],
        },
        {
            name => 'A.2.2', cipher => 'cnt',
            pms => 'ce0dd6b6704212152be4695a7e89f64c8929a40dbf0a5a55c2ce002b06bab62f',
            # label and seed of the master secret
            ms_seed => [ 'master secret',
          '6a523d6880dcc2dc75ccc43cfd04b616f5c3757b8077b76a9b504949fd3bfdb8' .
          'fe92c9516d0e1a67a04c33cd7f2c90b15e76dcc30815c19f92a6d100915af2db' ],
            ms => 'be5746c8bbb7847e978fd4c94f523452442c8eb172fde6281c18c54463b1f94c' .
                  '2bd9814005416dbb0f90a57ea4e06b50',
            r_c => '6a523d6880dcc2dc75ccc43cfd04b616f5c3757b8077b76a9b504949fd3bfdb8',
            r_s => 'fe92c9516d0e1a67a04c33cd7f2c90b15e76dcc30815c19f92a6d100915af2db',
            key_block => 'f337f6a86ff31fca52ea647cdee3b78334ab77b57fe0db2fc0c871ecdcaca5a8' .
                         'fba04c2132823a2496ef936f0ebcf30ea0cb7eaf6ca794754f1f45b17722deb4' .
                         '4e5bc32d4430af5893116acf81a3be0c90d2ea8e76e0840728baf5e2b2f940c0' .
                         'ae18267bb634c16a1d1ac1247350954b2fee9b77f30d18d554012b437860870a' .
                         'd921a84b07ff98af8c82386b91fbba64',
            # HASH(HM) and verify_data of the Finished messages
            client => [ 'f8d6feeb17644d17b03836a651eb8769bdeaa2d3eb1847f69191427c30d0178e',
                        'd3ee1dea725cd7080c744311' ],
            server => [ '9c9fc4e3325b5fb370b9942a71d26ef01071d8a5a18f69e8c20b70cc90e9a946',
                        'd6a2a697e9f23db0f9017a79' ],
            # content type, plaintext and fragment of the records 0, 1, 2
            client_records => [
                [ 22, '1400000cd3ee1dea725cd7080c744311',
                  '8854a0ed0ccbdae076fa7d22d763a8d1af701bbb' ],
                [ 23, '48454c4f0a',
                  'a8951d9389d1aefe3b' ],
                [ 21, '0100',
                  'f91fcd98f309' ],
            ],
            server_records => [
                [ 22, '1400000cd6a2a697e9f23db0f9017a79',
                  '7bddbb3c0a6a4a9e302b468ccd5cf786665ffebc' ],
                [ 23, '48454c4f0a',
                  '0f368e5cec86b4f8d7' ],
                [ 21, '0100',
                  '117b57ad5fed' ],
            ],
        },
    );
    plan(4 * 3 + 6 * 2 + 2 * 2 + 1);

    foreach my $test (@tests) {
        my $name = "RFC 9189 $test->{name}";
        is_output(prf_cmd($test->{pms}, @{$test->{ms_seed}}, 48), $test->{ms}, "$name: master secret");
        is_output(prf_cmd($test->{ms}, 'key expansion', $test->{r_s} . $test->{r_c}, length($test->{key_block}) / 2),
            $test->{key_block}, "$name: key material");
        foreach my $who ('client', 'server') {
            my ($hash, $verify_data) = @{$test->{$who}};
            is_output(prf_cmd($test->{ms}, "$who finished", $hash, length($verify_data) / 2),
                $verify_data, "$name: $who Finished");
        }

        # client_write_MAC, server_write_MAC, client_write, server_write, IVs
        my $ivs = substr($test->{key_block}, 4 * 64);
        my $cipher = $test->{cipher};
        foreach my $i (0, 1) {
            my $who = ('client', 'server')[$i];
            my ($mac_key, $enc_key) = map { substr($test->{key_block}, 64 * $_, 64) } ($i, $i + 2);
            my $iv = substr($ivs, $i * length($ivs) / 2, length($ivs) / 2);
            my @records = @{$test->{"${who}_records"}};

            if ($cipher eq 'cnt') {
                # the MAC and the key stream go on from record to record
                my ($maced, $plain, $encrypted) = ('', '', '');
                foreach my $seq (0 .. $#records) {
                    my ($type, $data, $fragment) = @{$records[$seq]};
                    $maced .= pack("NN CCCn H*", 0, $seq, $type, 3, 3, length($data) / 2, $data);
                    write_file("$tmp.dat", $maced);
                    $plain .= pack("H*", $data) . run(mac_cmd('gost-mac-12', $mac_key));
                    $encrypted .= $fragment;
                }
                write_file("$tmp.dat", $plain);
                is_output(enc_cmd('gost89-cnt-12', $enc_key, $iv), $encrypted, "$name: $who records");
                write_file("$tmp.dat", pack("H*", $encrypted));
                is_output(enc_cmd('gost89-cnt-12', $enc_key, $iv) =~ s/ -e / -d /r, unpack("H*", $plain),
                    "$name: $who records, decrypt");
                next;
            }

            # one key for all these records
            ($mac_key, $enc_key) = map { (tlstree("$cipher-ctr-omac", $_, '0' x 16))[2] } ($mac_key, $enc_key);
            foreach my $seq (0 .. $#records) {
                my ($type, $data, $fragment) = @{$records[$seq]};
                write_file("$tmp.dat", pack("NN CCCn H*", 0, $seq, $type, 3, 3, length($data) / 2, $data));
                my $mac = run(mac_cmd("$cipher-mac", $mac_key));
                write_file("$tmp.dat", pack("H*", $data) . $mac);
                # IV_n = IV + n
                my $iv_n = $cipher eq 'magma'
                    ? unpack("H*", pack("N", unpack("N", pack("H*", $iv)) + $seq))
                    : unpack("H*", pack("Q>", unpack("Q>", pack("H*", $iv)) + $seq));
                is_output(enc_cmd("$cipher-ctr-acpkm", $enc_key, $iv_n), $fragment, "$name: $who record $seq");
            }
        }
    }

    # CertificateVerify of the client, over the same hash as the master secret
    write_file("$tmp.crt", '-----BEGIN CERTIFICATE-----
MIIB4DCCAY2gAwIBAgIBATAKBggqhQMHAQEDAjBTMS4wLAYJKoZIhvcNAQkBFh90
bHMxMl9jbGllbnQyNTZBX0VAY3J5cHRvcHJvLnJ1MSEwHwYDVQQDHhgAQwBsAGkA
ZQBuAHQAMgA1ADYAQQBfAEUwHhcNMTcwNTI1MDkzMTE4WhcNMzAwNTAxMDkzMTE4
WjBTMS4wLAYJKoZIhvcNAQkBFh90bHMxMl9jbGllbnQyNTZBX0VAY3J5cHRvcHJv
LnJ1MSEwHwYDVQQDHhgAQwBsAGkAZQBuAHQAMgA1ADYAQQBfAEUwaDAhBggqhQMH
AQEBATAVBgkqhQMHAQIBAQEGCCqFAwcBAQICA0MABEB1SQt7+HnYHMWhuupmZQbf
tde/JWBneLck8xWeirFdD4bzSCyyqxCNWsLeTvsr+uA5OZTC3ofw00L4YYPxu+We
o0MwQTAdBgNVHQ4EFgQUdEkedzDTQqYoDnKhE53ZkIv68QMwCwYDVR0PBAQDAgeA
MBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqFAwcBAQMCA0EAHC01IrQRAtYgHyNQ
wcq0OsAa+w80Ub3C2xiLvLd4hCUc32A3uoMPSzHV6W/cm8HJWr5lgmbEhALgcN4f
KSck6A==
-----END CERTIFICATE-----
');
    write_file("$tmp.pub", scalar(run("$openssl_bin x509 -noout -pubkey -in $tmp.crt")));
    write_file("$tmp.dat", pack("H*", $tests[1]{ms_seed}[1]));
    # TLS reverses the bytes of the signature
    write_file("$tmp.sig", scalar(reverse(pack("H*",
        'f71f4362455bc55ba89a8faf018288ec00b32717482e7624b257d9797c8ff602' .
        'e315fdbd8de56d085418040e1b61bbf6b301ac263d50038b303113db3617503a'))));
    like_output("$openssl_bin pkeyutl -verify -pubin -inkey $tmp.pub -sigfile $tmp.sig -in $tmp.dat",
        qr/Verified Successfully/, "RFC 9189 A.1.3.2: CertificateVerify");
};

# 10. RFC 9367: the key schedule of TLS 1.3, see test_tls13_records.c for the records
subtest 'TLS 1.3 handshakes' => sub {
    my @tests = (
        {
            name => 'A.1', # ECDHE with GC512C, Kuznyechik
            ecdhe => [ [ 'client', '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIDBEAEBAQEBAQEBAQEBAQEBAQE
BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAwOBhAAEgYAvPGY/50c1ocQhFg3w
9DJmGF/TC25dboj8QGH66sqzOLEKG9IMsLTudX50oAJ9QJ/pN/AWM6Hj+aVRje/Q
+J+dPZ9sxlFBPewsdDZtg8R+4d5OQh9lzRFj6U6gwuGe1F01VYuTfZv9xezCsqIb
TsPVOylXmo/V4HSBECj7zxeZTw==
-----END PUBLIC KEY-----
' ],
                       [ 'server', '-----BEGIN PRIVATE KEY-----
MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIDBECqPKT0pQrAWzdCsTW1MKny
KuT14YUwHeyDLne6O81q8YSEhISEhISEhISEhISEhISEhISEhISEhISEhISEhIQE
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAwOBhAAEgYAF7r3z3cHS9fOCJDMk
EoTndkFIeTjqiHIfJiA+l5K1y5frcO8C6PcrdJHU8s/cMyrffxd46FSojdwhE/7F
J6FRcaBMsMVzeTp675u8pIa2sEayFJtG9DMpA+W3xDit0F4YXvv0VVdHWozL9qzt
Gi60FvkWcp1875y9gzSYkwSvrg==
-----END PUBLIC KEY-----
' ] ],
            secrets => {
                'ECDHE' => '4de60d21ea8fb9220d146423b490da40ccebc43bc589db79b831a47d6b063007' .
                         'dd03405a1b7976b623dcaa69b011ae106e7e4174385f8626e121b5994363c99f',
            },
            messages => {
                CH => '010000de03030303030303030303030303030303030303030303030303030303' .
                      '030303030303000002c105010000b3000a000400020028000d0010000e070907' .
                      '0a070b070c070d070e070f002b0003020304002d000201000033008600840028' .
                      '008005eebdf3ddc1d2f5f3822433241284e77641487938ea88721f26203e9792' .
                      'b5cb97eb70ef02e8f72b7491d4f2cfdc332adf7f1778e854a88ddc2113fec527' .
                      'a15171a04cb0c573793a7aef9bbca486b6b046b2149b46f4332903e5b7c438ad' .
                      'd05e185efbf45557475a8ccbf6aced1a2eb416f916729d7cef9cbd8334989304' .
                      'afae',
                SH => '020000b603038383838383838383838383838383838383838383838383838383' .
                      '83838383838300c10500008e002b0002030400330084002800802f3c663fe747' .
                      '35a1c421160df0f43266185fd30b6e5d6e88fc4061faeacab338b10a1bd20cb0' .
                      'b4ee757e74a0027d409fe937f01633a1e3f9a5518defd0f89f9d3d9f6cc65141' .
                      '3dec2c74366d83c47ee1de4e421f65cd1163e94ea0c2e19ed45d35558b937d9b' .
                      'fdc5ecc2b2a21b4ec3d53b29579a8fd5e074811028fbcf17994f',
                EE => '080000020000',
                CERT => '0b0001510000014d000148308201443081f2a00302010202023039300a06082a' .
                        '85030701010302301b3119301706035504031310676f73742e6578616d706c65' .
                        '2e636f6d301e170d3230303232383131303833375a170d333030323235313130' .
                        '3833375a301b3119301706035504031310676f73742e6578616d706c652e636f' .
                        '6d305e301706082a85030701010101300b06092a850307010201010203430004' .
                        '40f383cee83048b4eb14c71a7f6de44a37ce11a6ac1750f1cfb8dad8a38ccdd8' .
                        'fd06656f7cfc075f4083c3716221478f1ee24c6b1b70cce3c72afd2ace65c775' .
                        'bca321301f301d0603551d0e04160414f330fa7166df095af3a073bc3b8ea356' .
                        'd7dfac71300a06082a85030701010302034100ab2eda23f49b48623b0cff5906' .
                        'b7dd3c23b473570b296a0871dd15ef9a33201b97904a5cfa6c931c5473dc0c5a' .
                        '5f2fbb2e50cf587ae27c4d8e52eb80189dd08b0000',
                CV => '0f000044070a0040a0aa13915c5b80c602e2fd85804f992c771597ad37857ad6' .
                      'bc2a9d7bc5febec37c7294baa23cf69d03e4710bd70813fdac596bc158e756bd' .
                      '371c442e9522de87',
                FIN => '14000020e0baa33614e069697e4dfab071b9725773f8fe1a326a662d0f52309b' .
                       '45b6e031',
            },
            # name, messages, hash
            transcripts => [
                [ 'TH1', 'CH SH',
                  '993ba722124af3cbfd4771e7fae32ac1d0e9278cf7843fcbc620e1a0085a87a1' ],
                [ 'THCertificateVerify', 'CH SH EE CERT',
                  'e0cc4bc14bec5d13192cdc6622b4fda9676a1b50e456830bb5f07e0121227306' ],
                [ 'THFinished', 'CH SH EE CERT CV',
                  '03ec9b1d0b3741424572bac9df3aa52c03efe9e958076943afd85819bc602f46' ],
                [ 'TH2', 'CH SH EE CERT CV FIN',
                  '9ebc5fbe32d9f40d48f8eecebb6231a533c2c0ef243277b96d6f7ad3bbfd1494' ],
            ],
            schedule => [
                [ 'EarlySecret', 'extract', 'zero', 'zero',
                  'fbdefbe527feea665aab9277a2163b8343084fd191c46066260fac6fd1436c72' ],
                [ 'Derived #0', 'expand', 'EarlySecret', 'derived', 'empty',
                  'dbc3c826d877a3b7d2d2453dbfdc6cfbfb1151b3e84f0c8f26011d8d5bf3edf7' ],
                [ 'HandshakeSecret', 'extract', 'Derived #0', 'ECDHE',
                  '44245e2c4332d1f78b0f8d16f403eb69ed2a4053847cdc39fa8b3d2974f745e7' ],
                [ 'SHTS', 'expand', 'HandshakeSecret', 's hs traffic', 'TH1',
                  '70a5f2463df60dbaa2368b67fd45aeff7c1a0ba42d8abd72415ecd1d94e9ef54' ],
                [ 'server_write_key_hs', 'expand', 'SHTS', 'key', '',
                  'e13764b54b9e1b47d43398d6d216df24c289a396ab6c5b524bbb9c06f39fef01' ],
                [ 'server_write_iv_hs', 'expand', 'SHTS', 'iv', '',
                  '6969ffaaa4525281eebbeb4cbd0b640e' ],
                [ 'server_finished_key', 'expand', 'SHTS', 'finished', '',
                  '53f1c0388f8a70c0bca0dd21a030f2381c3437cd0e7ec93d0a965e25632dd79a' ],
                [ 'server Finished', 'hmac', 'server_finished_key', 'THFinished',
                  'e0baa33614e069697e4dfab071b9725773f8fe1a326a662d0f52309b45b6e031' ],
                [ 'Derived #1', 'expand', 'HandshakeSecret', 'derived', 'empty',
                  'ea3c54bbd14ef9d750776fabe395be2abddbbbb71c13c2bd609e3515794afa02' ],
                [ 'MainSecret', 'extract', 'Derived #1', 'zero',
                  '31bb1d612ccd5332688a551a48ca250f24783d4ab0b4a76d3fe5067a2616a4a3' ],
                [ 'SATS', 'expand', 'MainSecret', 's ap traffic', 'TH2',
                  '87734f4b4cfd17b97b834d822d9d7379f6f5e03b80b52aeb2aff510edd83dbd2' ],
                [ 'server_write_key_ap', 'expand', 'SATS', 'key', '',
                  '475e4c514cc6318c3a5f000f1265bd1ab5f0de1af357ed0079ec5ff0afbd030c' ],
                [ 'server_write_iv_ap', 'expand', 'SATS', 'iv', '',
                  'afe91f7118354026317e1ab4d82217b8' ],
                [ 'CHTS', 'expand', 'HandshakeSecret', 'c hs traffic', 'TH1',
                  'b3f7113d3526554fe655e56fab79b1a03de33596e33088c7783719a9a4b0dccd' ],
                [ 'client_finished_key', 'expand', 'CHTS', 'finished', '',
                  '2f21548cf5277869ae490de7bc15ace639f657e3582a5a634b0a915695d54c42' ],
                [ 'client Finished', 'hmac', 'client_finished_key', 'TH2',
                  '085fc7fd79b6d111cd8d3ff6b23a065a7af7a6387342a5f3576814cd004719d2' ],
                [ 'client_write_key_hs', 'expand', 'CHTS', 'key', '',
                  '581688d76efe122bb55f62b38ef01bcc8c88db83e9ea4d55d3898c53721fc384' ],
                [ 'client_write_iv_hs', 'expand', 'CHTS', 'iv', '',
                  '439a07453d0bea0c1d1beb738eb5b8dd' ],
                [ 'CATS', 'expand', 'MainSecret', 'c ap traffic', 'TH2',
                  '8acf746bec31176cbd142c75806c270a0aef6fc38e0d8fdcb5a88525363ade81' ],
                [ 'client_write_key_ap', 'expand', 'CATS', 'key', '',
                  '7be64e2c12787b5b8c8756c43d92faef64f15a3a3c1081ad34bca506f0322415' ],
                [ 'client_write_iv_ap', 'expand', 'CATS', 'iv', '',
                  '310957ef71314433f576cc9b00ad9354' ],
            ],
            # TLSTREE: root key, sequence number, key of the record
            suite => 'kuznyechik-mgm-s',
            record_keys => [
                [ 'server_write_key_hs', '0000000000000000', '56ee1813727249c9dcdf3513787edb93df62c61ee7b126c50f26c0aaafae00e1' ],
                [ 'server_write_key_ap', '0000000000000000', 'c8fc93d7c586f2b0a3101baa6a979e4e3886706551e81187e97880409c7e8ee9' ],
                [ 'server_write_key_ap', '0000000000000008', 'd3cd87d5687407823978344c06b928a85898b739a31d3de5ff2b788ef39196ed' ],
                [ 'client_write_key_hs', '0000000000000000', 'e1c59b4169d896107f78456893a3751e1573543dad8cb74069e6814a513bbb1c' ],
                [ 'client_write_key_ap', '0000000000000000', 'd49a571549e748949fa24b8834232ca875d37a26c4bb5c62a261dab372650526' ],
                [ 'client_write_key_ap', '0000000000000008', 'b82d7825d15fae18a7013228b31cb0c59752c6409c5f7899ecc6950f7463c090' ],
            ],
        },
        {
            name => 'A.2', # external PSK and ECDHE with GC256B, Magma, HelloRetryRequest
            ecdhe => [ [ 'client', '-----BEGIN PRIVATE KEY-----
MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQECBCACAgICAgICAgICAgICAgIC
AgICAgICAgICAgICAgICAg==
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MF4wFwYIKoUDBwEBAQEwCwYJKoUDBwECAQECA0MABEA9L7Bn4QbMmYD7iEKBEWS6
cIu7UDjV7fvuHV5d++b3TxkxIXxnwr30YlPbnONIckHy29hOLavfZUVYUbCxmu/s
-----END PUBLIC KEY-----
' ],
                       [ 'server', '-----BEGIN PRIVATE KEY-----
MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQECBCCDg4ODg4ODg4ODg4ODg4OD
g4ODg4ODg4ODg4ODg4ODgw==
-----END PRIVATE KEY-----
',
'-----BEGIN PUBLIC KEY-----
MF4wFwYIKoUDBwEBAQEwCwYJKoUDBwECAQECA0MABEDTWqeVxFJFCUlZHWDn1cB2
BW1mRvO4BwjNwucDTehfaNESLcMqO5htQP+RBiKgbBIm2ew6fTpS4KN8KCxHYCpD
-----END PUBLIC KEY-----
' ] ],
            secrets => {
                'ePSK' => '8080808080808080808080808080808080808080808080808080808080808080',
                'ECDHE' => '985a8659d55a8d48e0e6771396580b2cdcda37e92aee1814d10e1bf2a44f0d24',
            },
            messages => {
                CH1 => '0100007b03030101010101010101010101010101010101010101010101010101' .
                       '010101010101000002c10401000050000a0006000400230028002b0003020304' .
                       '002d000201010033000200000029002f000a00046550534b00000000',
                BINDER1 => '0021206f3a0b91f2945ef7056db74302bc34b6df77a88e09c587508ab6287c6c' .
                           '0514ad',
                HRR => '020000340303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e' .
                       '09e2c8a8339c00c10400000c002b00020304003300020023',
                CH2 => '010000bf03030101010101010101010101010101010101010101010101010101' .
                       '010101010101000002c10401000094000a0006000400230028002b0003020304' .
                       '002d0002010100330046004400230040d35aa795c452450949591d60e7d5c076' .
                       '056d6646f3b80708cdc2e7034de85f68d1122dc32a3b986d40ff910622a06c12' .
                       '26d9ec3a7d3a52e0a37c282c47602a430029002f000a00046550534b00000000',
                BINDER2 => '0021200bf74aa3933b7d1a66961b6e2cfb6a2804d696bb607710e3f56dda91f5' .
                           '6b57cb',
                SH => '0200007c03038282828282828282828282828282828282828282828282828282' .
                      '82828282828200c104000054002b0002030400330044002300403d2fb067e106' .
                      'cc9980fb8842811164ba708bbb5038d5edfbee1d5e5dfbe6f74f1931217c67c2' .
                      'bdf46253db9ce3487241f2dbd84e2dabdf65455851b0b19aefec002900020000',
                EE => '080000020000',
                FIN => '1400002096145b6168e01c4cf2995096ee12c86b1f531f960a489de9c3442a24' .
                       '33e9aeee',
            },
            # name, messages, hash
            transcripts => [
                [ 'THbinder', 'CH1',
                  'cc9ca9fc18df7a2f5f6327d77beadcf1a73d80977febeab4f0d3833930002b8d' ],
                [ 'THbinder2', 'HASH(CH1+BINDER1) HRR CH2',
                  '737c63741b3aeadfc873df6eea811932bfce934faa8584f144f87713e0d0ca32' ],
                [ 'TH1', 'HASH(CH1+BINDER1) HRR CH2 BINDER2 SH',
                  '888d5d1e15986505973ef20f9afaf57120a366c2d21991d15e25070c3d07d5e9' ],
                [ 'THFinished', 'HASH(CH1+BINDER1) HRR CH2 BINDER2 SH EE',
                  'e05dd6c9deba093d72ad6f4a7d0e1195fce7ae3193f2ff5b2d0bf6148ecbe7b9' ],
                [ 'TH2', 'HASH(CH1+BINDER1) HRR CH2 BINDER2 SH EE FIN',
                  '530624ee076fffe104dc15ebb42d788f1e4feb3e8c2dcfa5cb85d72f81d06d15' ],
            ],
            schedule => [
                [ 'EarlySecret', 'extract', 'zero', 'ePSK',
                  '42307a996818340dd0562f7febe62ab570f3bc889ca9293a890df209b91bbbf3' ],
                [ 'binder_key', 'expand', 'EarlySecret', 'ext binder', 'empty',
                  'a43762c35e75541a1558a08d1550d3294cc3f90c7399ecc050b91537a24cd5e4' ],
                [ 'finished_binder_key', 'expand', 'binder_key', 'finished', '',
                  'f56f59c2e2f8e77c69801fb17db4c18bed96eb32fcd7ab95add6b1cff173e665' ],
                [ 'PSK binder', 'hmac', 'finished_binder_key', 'THbinder',
                  '6f3a0b91f2945ef7056db74302bc34b6df77a88e09c587508ab6287c6c0514ad' ],
                [ 'PSK binder 2', 'hmac', 'finished_binder_key', 'THbinder2',
                  '0bf74aa3933b7d1a66961b6e2cfb6a2804d696bb607710e3f56dda91f56b57cb' ],
                [ 'Derived #0', 'expand', 'EarlySecret', 'derived', 'empty',
                  '6b4e9c49c5c6f17f60b2b84b550a163814095b80888ec0b0ca52e4090cb3f8be' ],
                [ 'HandshakeSecret', 'extract', 'Derived #0', 'ECDHE',
                  'a9cbe658502f3fd11866515fd615e9880d1e61b52834bbfd5f19c24c53c8797f' ],
                [ 'SHTS', 'expand', 'HandshakeSecret', 's hs traffic', 'TH1',
                  '4ef868e55b27f8888a6f82daa70b011bdab1779510f08878a0222b3e2c76e683' ],
                [ 'server_write_key_hs', 'expand', 'SHTS', 'key', '',
                  'db619b58f4411e334f07eac77cefefca7841f54088b8d0d5ce6a62c98285c681' ],
                [ 'server_write_iv_hs', 'expand', 'SHTS', 'iv', '',
                  'fc9e2ac66304c25b' ],
                [ 'server_finished_key', 'expand', 'SHTS', 'finished', '',
                  'af41f77acb18b4c59de0f78d46d5ae957aa492a7d8d82a36f4b209b8207c7903' ],
                [ 'server Finished', 'hmac', 'server_finished_key', 'THFinished',
                  '96145b6168e01c4cf2995096ee12c86b1f531f960a489de9c3442a2433e9aeee' ],
                [ 'CHTS', 'expand', 'HandshakeSecret', 'c hs traffic', 'TH1',
                  'df004b79a1d35155971b0e84c891997ffee6d01b270423cc74644b25473e7860' ],
                [ 'client_finished_key', 'expand', 'CHTS', 'finished', '',
                  '1fa67d289ff2a685c7be13fdf560a6d5a9f5ea8563ad6cc7b485307659a55581' ],
                [ 'client Finished', 'hmac', 'client_finished_key', 'TH2',
                  'bb830994be38a98ffca3bfd235cd807e81821e6737ab983143dca97b9ee02325' ],
                [ 'client_write_key_hs', 'expand', 'CHTS', 'key', '',
                  'df66601eddd64e961dfc7dd0212ef225c00533e6daa4ad24185ebeb224b546b8' ],
                [ 'client_write_iv_hs', 'expand', 'CHTS', 'iv', '',
                  'e8943c9fa28856a1' ],
                [ 'Derived #1', 'expand', 'HandshakeSecret', 'derived', 'empty',
                  'bc4d6fe3d94378211d3d641c7592ebaa7aa296479c57bdd1e14c7b049f6df1cd' ],
                [ 'MainSecret', 'extract', 'Derived #1', 'zero',
                  'dbff82862e54a1413e6c2ed82c6da5affdbfde12302e49755b61f20632e10a42' ],
                [ 'SATS', 'expand', 'MainSecret', 's ap traffic', 'TH2',
                  '5291262becb52269343ae8279b4354b18922d51504608ba721c472467eeee878' ],
                [ 'server_write_key_ap', 'expand', 'SATS', 'key', '',
                  '15d92c5147b21310ededf55b3d7ab776817d6fe2fcf230d7e3f29275f6e241ec' ],
                [ 'server_write_iv_ap', 'expand', 'SATS', 'iv', '',
                  '712e2f11cd506eb9' ],
                [ 'CATS', 'expand', 'MainSecret', 'c ap traffic', 'TH2',
                  '20d985d5b84d9d8d4e5ecfcdbcdd674155f182f7287b184da553425c6c645783' ],
                [ 'client_write_key_ap', 'expand', 'CATS', 'key', '',
                  'ebd271de19fee18bb1998f69af5b6ae18958e8d3702f12fbb5b03f6fd691fefa' ],
                [ 'client_write_iv_ap', 'expand', 'CATS', 'iv', '',
                  '18fb038dbf7241e6' ],
            ],
            # TLSTREE: root key, sequence number, key of the record
            suite => 'magma-mgm-l',
            record_keys => [
                [ 'server_write_key_hs', '0000000000000000', '3c7df35eacf4fe71ea6adce0dc445dd3a929efcd083f182fbd5142ba686d3884' ],
                [ 'server_write_key_ap', '0000000000000000', '7bb881553598def534fcaf9b77a3355bc3bca3874d6740f6cbf5c1b6d35c65ed' ],
                [ 'server_write_key_ap', '0000000000000080', '93d5d6e1036fdfb3efbf31e6da5eece685171c977ff9cd6c3a3f67c0224ab6eb' ],
                [ 'client_write_key_hs', '0000000000000000', 'bd009ffc04a0529e6078eba5a07ade74937ff3a1ab75f7ae05190478519b6df3' ],
                [ 'client_write_key_ap', '0000000000000000', '862a74180b4ae4c2d15f4a62ed8a4a75b08d72b046afdecb3a8ef0c267f456bd' ],
            ],
        },
    );
    plan(2 * 2 + 4 + 5 + 21 + 25 + 6 + 5 + 2);

    my $kdf = "$openssl_bin kdf -binary -kdfopt digest:md_gost12_256";
    foreach my $test (@tests) {
        my $name = "RFC 9367 $test->{name}";
        my %value = ( %{$test->{secrets}}, 'zero' => '0' x 64 );

        foreach my $side (@{$test->{ecdhe}}) {
            my ($who, $prv, $pub) = @$side;
            write_file("$tmp.prv", $prv);
            write_file("$tmp.pub", $pub);
            is_output("$openssl_bin pkeyutl -derive -inkey $tmp.prv -peerkey $tmp.pub",
                $value{ECDHE}, "$name: ECDHE, $who");
        }

        # HASH() stands for the message_hash of RFC 8446 4.4.1
        my $hash_cmd = "$openssl_bin dgst -binary -md_gost12_256 $tmp.dat";
        foreach my $transcript ([ 'empty', '', undef ], @{$test->{transcripts}}) {
            my ($what, $messages, $hash) = @$transcript;
            my $data = '';
            foreach my $message (split / /, $messages) {
                if ($message =~ /^HASH\((.*)\)$/) {
                    write_file("$tmp.dat", pack("H*", join('', map { $test->{messages}{$_} } split(/\+/, $1))));
                    $data .= "\xfe\0\0\x20" . run($hash_cmd);
                } else {
                    $data .= pack("H*", $test->{messages}{$message});
                }
            }
            write_file("$tmp.dat", $data);
            if (defined $hash) {
                is_output($hash_cmd, $hash, "$name: $what");
            }
            $value{$what} = $hash // unpack("H*", run($hash_cmd));
        }

        foreach my $step (@{$test->{schedule}}) {
            my ($what, $op, $key, @args) = @$step;
            my $expected = pop @args;
            my $cmd;
            if ($op eq 'extract') {
                # HKDF-Extract(salt, IKM)
                $cmd = "$kdf -keylen 32 -kdfopt mode:EXTRACT_ONLY -kdfopt hexsalt:$value{$key} -kdfopt hexkey:$value{$args[0]} HKDF";
            } elsif ($op eq 'expand') {
                # HKDF-Expand-Label(secret, label, context), "tls13 " is the prefix of the label
                my ($label, $context) = @args;
                $cmd = "$kdf -keylen " . length($expected) / 2 . " -kdfopt mode:EXPAND_ONLY -kdfopt hexkey:$value{$key}" .
                    " -kdfopt hexprefix:746c73313320 -kdfopt hexlabel:" . unpack("H*", $label) .
                    ($context ne '' ? " -kdfopt hexdata:$value{$context}" : '') . " TLS13-KDF";
            } else {
                write_file("$tmp.dat", pack("H*", $value{$args[0]}));
                $cmd = hmac_cmd('md_gost12_256', $value{$key});
            }
            is_output($cmd, $expected, "$name: $what");
            $value{$what} = $expected;
        }

        foreach my $record (@{$test->{record_keys}}) {
            my ($root, $seq, $key) = @$record;
            is((tlstree($test->{suite}, $value{$root}, $seq))[2], $key, "$name: TLSTREE($root, 0x$seq)");
        }
    }

    # CertificateVerify of the server, the bytes are reversed as in TLS 1.2
    my %a1 = %{$tests[0]};
    write_file("$tmp.crt", '-----BEGIN CERTIFICATE-----
MIIBRDCB8qADAgECAgIwOTAKBggqhQMHAQEDAjAbMRkwFwYDVQQDExBnb3N0LmV4
YW1wbGUuY29tMB4XDTIwMDIyODExMDgzN1oXDTMwMDIyNTExMDgzN1owGzEZMBcG
A1UEAxMQZ29zdC5leGFtcGxlLmNvbTBeMBcGCCqFAwcBAQEBMAsGCSqFAwcBAgEB
AgNDAARA84PO6DBItOsUxxp/beRKN84RpqwXUPHPuNrYo4zN2P0GZW98/AdfQIPD
cWIhR48e4kxrG3DM48cq/SrOZcd1vKMhMB8wHQYDVR0OBBYEFPMw+nFm3wla86Bz
vDuOo1bX36xxMAoGCCqFAwcBAQMCA0EAqy7aI/SbSGI7DP9ZBrfdPCO0c1cLKWoI
cd0V75ozIBuXkEpc+myTHFRz3AxaXy+7LlDPWHrifE2OUuuAGJ3Qiw==
-----END CERTIFICATE-----
');
    write_file("$tmp.pub", scalar(run("$openssl_bin x509 -noout -pubkey -in $tmp.crt")));
    write_file("$tmp.dat", ' ' x 64 . "TLS 1.3, server CertificateVerify\0" . pack("H*", $a1{transcripts}[1][2]));
    my $digest = run("$openssl_bin dgst -binary -md_gost12_256 $tmp.dat");
    write_file("$tmp.dat", $digest);
    write_file("$tmp.sig", scalar(reverse(substr(pack("H*", $a1{messages}{CV}), 8))));
    like_output("$openssl_bin pkeyutl -verify -pubin -inkey $tmp.pub -sigfile $tmp.sig -in $tmp.dat",
        qr/Verified Successfully/, "RFC 9367 A.1: CertificateVerify");
    like_output("$openssl_bin verify -no_check_time -check_ss_sig -CAfile $tmp.crt $tmp.crt",
        qr/: OK$/m, "RFC 9367 A.1: self-signed certificate of the server");
};

# 11. CMS: the examples of TC 26, R 1323565.1.025-2019. The messages are the
# files of the TCL tests, the text is in CP1251
subtest 'CMS' => sub {
    my $dir = abs_path(dirname(__FILE__) . "/../tcl_tests/tc26_cms");
    my $read_cms = sub {
        open my $f, "<", "$dir/$_[0].pem" or die "$_[0]: $!";
        my ($base64) = join('', <$f>) =~ /-----BEGIN CMS-----\n(.*?)-----END/s;
        return decode_base64($base64);
    };
    # "Test example for the structure ..."
    my $text = pack("H*", 'caeeedf2f0eeebfcedfbe920eff0e8ece5f020e4ebff20f1f2f0f3eaf2f3f0fb20');
    my $cms = "$openssl_bin cms -binary -inform DER -in $tmp.dat";

    my @signed = (
        # [ name, file, type, option ]
        [ 'signed data, 512 bits, signed attributes', 'signed_a111', 'SignedData', '-verify -noverify' ],
        [ 'signed data, 256 bits', 'signed_a121', 'SignedData', '-verify -noverify' ],
        [ 'digested data, 256 bits', 'hashed_a311', 'DigestData', '-digest_verify' ],
        [ 'digested data, 512 bits', 'hashed_a321', 'DigestData', '-digest_verify' ],
    );
    my $k512 = "-inkey $dir/recipient512_key.pem";
    my $k256 = "-inkey $dir/recipient256_key.pem";
    # The key is a little-endian number in the document
    my $key = '-secretkey ' . unpack("H*", reverse(pack("H*",
        '8f5eef8814d228fb2bbc5612323730cfa33db7263cc2c0a01a6c6953f33d61d5')));
    # A.9.1 (encrypted_magma_a411) is not here: OpenSSL gives the MAC of the
    # message to the cipher only for EnvelopedData, not for EncryptedData.
    # The last column is what the provider needs, see provider_cms_level(). 3:
    # there is no key agreement with the keys of a provider in OpenSSL
    my @encrypted = (
        # [ name, file, type, options, is there a MAC (the last bytes), level ]
        [ 'A.7.1: key agreement, kuznyechik-ctr-acpkm-omac', 'encrypted_keyagree_a211', 'EnvelopedData',
          "-decrypt $k512 -recip $dir/recipient512_cert.pem -originator $dir/sender512_cert.pem", 1, 3 ],
        [ 'A.7.2: key agreement, magma-ctr-acpkm', 'encrypted_keyagree_a221', 'EnvelopedData',
          "-decrypt $k256 -recip $dir/recipient256_cert.pem -originator $dir/sender256_cert.pem", 0, 3 ],
        [ 'A.7.3: key transport, kuznyechik-ctr-acpkm', 'encrypted_keytrans_a231', 'EnvelopedData',
          "-decrypt $k256", 0, 2 ],
        [ 'A.7.4: key transport, magma-ctr-acpkm-omac', 'encrypted_keytrans_r1323565_a74', 'EnvelopedData',
          "-decrypt $k512", 1, 2 ],
        [ 'A.9.2: encrypted data, kuznyechik-ctr-acpkm', 'encrypted_kuznyechik_a421', 'EncryptedData',
          "-EncryptedData_decrypt $key", 0, 1 ],
    );
    my $null = File::Spec->devnull();
    my $name = 'R 1323565.1.025-2019';
    plan(2 * @signed + @encrypted + 2);

    foreach my $test (@signed) {
        my ($title, $file, $type, $option) = @$test;
        my $message = $read_cms->($file);
        write_file("$tmp.dat", $message);
        is(run_text("$cms $option 2>$null"), "$text$type.", "$name, $title");
        write_file("$tmp.dat", $message =~ s/\Q$type.\E/$type!/r);
        like_output("$cms $option -out $null", qr/erification failure/i, "$name, $title: changed text", 4);
    }

    my $level = $target eq 'provider' ? Utils::provider_cms_level($openssl_bin) : 3;
    foreach my $test (@encrypted) {
        my ($title, $file, $type, $options, $mac, $need) = @$test;
        SKIP: {
            skip("$title: CMS of OpenSSL cannot do it with a provider", $mac ? 2 : 1)
                if $level < $need;
            my $message = $read_cms->($file);
            write_file("$tmp.dat", $message);
            is(run_text("$cms $options"), "$text$type.", "$name $title");
            last SKIP unless $mac;
            substr($message, -1) ^= "\1";
            write_file("$tmp.dat", $message);
            like_output("$cms $options -out $null", qr/bad mac/, "$name $title: changed MAC", 4);
        }
    }
};

# CMS with GOST 28147-89 in the CFB mode: RFC 4490 9.2 and 9.3. The RFC has no
# text of the messages, the key is in RFC 4491 4.2
subtest 'CMS with GOST 28147-89' => sub {
    skip_all("CMS of OpenSSL cannot decrypt with the keys and ciphers of a provider")
        if $target eq 'provider' && Utils::provider_cms_level($openssl_bin) < 2;
    plan(3);
    write_file("$tmp.crt", $rfc4491_cert);
    write_file("$tmp.prv", "-----BEGIN PRIVATE KEY-----\n" .
'MEUCAQAwHAYGKoUDAgITMBIGByqFAwICJAAGByqFAwICHgEEIgIgCyk74FDQCCva
54VjGmuraPNbQnhtbdpWr68WmJEED3c=
' . "-----END PRIVATE KEY-----\n");
    my $cmd = "$openssl_bin cms -decrypt -binary -inform DER -in $tmp.dat -recip $tmp.crt -inkey $tmp.prv";

    write_file("$tmp.dat", decode_base64(
'MIIBpwYJKoZIhvcNAQcDoIIBmDCCAZQCAQAxggFTMIIBTwIBADCBgTBtMR8wHQYD
VQQDDBZHb3N0UjM0MTAtMjAwMSBleGFtcGxlMRIwEAYDVQQKDAlDcnlwdG9Qcm8x
CzAJBgNVBAYTAlJVMSkwJwYJKoZIhvcNAQkBFhpHb3N0UjM0MTAtMjAwMUBleGFt
cGxlLmNvbQIQK/XGHsIRvRfH3NRiZrQuITAcBgYqhQMCAhMwEgYHKoUDAgIkAAYH
KoUDAgIeAQSBpzCBpDAoBCBqL6ghBpVon5/kR6qey2EVK35BYLxdjfv1PSgbGJr5
dQQENm2Yt6B4BgcqhQMCAh8BoGMwHAYGKoUDAgITMBIGByqFAwICJAAGByqFAwIC
HgEDQwAEQE0rLzOQ5tyj3VUqzd/g7/sx93N+Tv+/eImKK8PNMZQESw5gSJYf28dd
Em/askCKd7W96vLsNMsjn5uL3Z4SwPYECJeV4ywrrSsMMDgGCSqGSIb3DQEHATAd
BgYqhQMCAhUwEwQIvBCLHwv/NCkGByqFAwICHwGADKqOch3uT7Mu4w+hNw==
'));
    is(run_text($cmd), "sample text\n", "RFC 4490 9.3: key transport");

    # Key agreement (id-GostR3410-2001-CryptoPro-ESDH), the key wrapped with
    # id-Gost28147-89-None-KeyWrap. Then the same message with the key wrapped
    # again with id-Gost28147-89-CryptoPro-KeyWrap and the OID of this wrap:
    # not in the RFC, made with the KEK and the CEK of test_keywrap_cipher.c
    SKIP: {
        skip("OpenSSL has no CMS key agreement with the keys of a provider", 2)
            if $target eq 'provider';
        write_file("$tmp.dat", decode_base64(
'MIIBpAYJKoZIhvcNAQcDoIIBlTCCAZECAQIxggFQoYIBTAIBA6BloWMwHAYGKoUD
AgITMBIGByqFAwICJAAGByqFAwICHgEDQwAEQLNVOfRngZcrpcTZhB8n+4HtCDLm
mtTyAHi4/4Nk6tIdsHg8ff4DwfQG5DvMFrnF9vYZNxwXuKCqx9GhlLOlNiChCgQI
L/D20YZLMoowHgYGKoUDAgJgMBQGByqFAwICDQAwCQYHKoUDAgIfATCBszCBsDCB
gTBtMR8wHQYDVQQDDBZHb3N0UjM0MTAtMjAwMSBleGFtcGxlMRIwEAYDVQQKDAlD
cnlwdG9Qcm8xCzAJBgNVBAYTAlJVMSkwJwYJKoZIhvcNAQkBFhpHb3N0UjM0MTAt
MjAwMUBleGFtcGxlLmNvbQIQK/XGHsIRvRfH3NRiZrQuIQQqMCgEIBajHOfOTukN
8ex0aQRoHsefOu24Ox8dSn75pdnLGdXoBAST/YZ+MDgGCSqGSIb3DQEHATAdBgYq
hQMCAhUwEwQItzXhegc1oh0GByqFAwICHwGADDmxivS/qeJlJbZVyQ==
'));
        is(run_text($cmd), "sample text\n", "RFC 4490 9.2: key agreement");

        write_file("$tmp.dat", decode_base64(
'MIIBpAYJKoZIhvcNAQcDoIIBlTCCAZECAQIxggFQoYIBTAIBA6BloWMwHAYGKoUDAgITMBIGByqF
AwICJAAGByqFAwICHgEDQwAEQLNVOfRngZcrpcTZhB8n+4HtCDLmmtTyAHi4/4Nk6tIdsHg8ff4D
wfQG5DvMFrnF9vYZNxwXuKCqx9GhlLOlNiChCgQIL/D20YZLMoowHgYGKoUDAgJgMBQGByqFAwIC
DQEwCQYHKoUDAgIfATCBszCBsDCBgTBtMR8wHQYDVQQDDBZHb3N0UjM0MTAtMjAwMSBleGFtcGxl
MRIwEAYDVQQKDAlDcnlwdG9Qcm8xCzAJBgNVBAYTAlJVMSkwJwYJKoZIhvcNAQkBFhpHb3N0UjM0
MTAtMjAwMUBleGFtcGxlLmNvbQIQK/XGHsIRvRfH3NRiZrQuIQQqMCgEIAMG9wApPY6nLqNbFXYm
7desVuyWLwW4C00/ZAn0sXHPBARfY9tJMDgGCSqGSIb3DQEHATAdBgYqhQMCAhUwEwQItzXhegc1
oh0GByqFAwICHwGADDmxivS/qeJlJbZVyQ==
'));
        is(run_text($cmd), "sample text\n",
           "RFC 4490 9.2 with id-Gost28147-89-CryptoPro-KeyWrap");
    }
};

# 12. PKCS#12: RFC 9548 A.2 and A.3
subtest 'PFX' => sub {
    plan(2 * 2);
    SKIP: {
        skip("OpenSSL needs patches/pkcs12 for the ciphers of a provider", 4)
            if $target eq 'provider' && !$ENV{TLS13_PATCHED_OPENSSL};
        write_file("$tmp.crt", "-----BEGIN CERTIFICATE-----\n" .
'MIICLjCCAdugAwIBAgIEAYy6hDAKBggqhQMHAQEDAjA4MQ0wCwYDVQQKEwRUSzI2
MScwJQYDVQQDEx5DQSBUSzI2OiBHT1NUIDM0LjEwLTEyIDI1Ni1iaXQwHhcNMDEw
MTAxMDAwMDAwWhcNNDkxMjMxMDAwMDAwWjA7MQ0wCwYDVQQKEwRUSzI2MSowKAYD
VQQDEyFPUklHSU5BVE9SOiBHT1NUIDM0LjEwLTEyIDUxMi1iaXQwgaAwFwYIKoUD
BwEBAQIwCwYJKoUDBwECAQIBA4GEAASBgLSLt1q8KQ4YZVxioU+1LV9QhE7MHR9g
BEh7S1yVNGlqt7+rNG5VFqmrPM74rbUsOlhV8M+zZKprXdk35Oz8lSW/n2oIUHZx
ikXIH/SSHj4rv3K/Puvz7hYTQSZl/xPdp78nUmjrEa6d5wfX8biEy2z0dgufFvAk
Mw1Ua4gdXqDOo4GHMIGEMGMGA1UdIwRcMFqAFKxsDkxEZqJCluKfCTslZvPLpFMq
oTykOjA4MQ0wCwYDVQQKEwRUSzI2MScwJQYDVQQDEx5DQSBUSzI2OiBHT1NUIDM0
LjEwLTEyIDI1Ni1iaXSCBAGMuoEwHQYDVR0OBBYEFH4GVwmYDK1rCKhX7nkAWDrJ
16CkMAoGCCqFAwcBAQMCA0EACl6p8dAbpi9Hk+3mgMyI0WIh17IrlrSp/mB0F7Zz
Mt8XUD1Dwz3JrrnxeXnfMvOA5BdUJ9hCyDgMVAGs/IcEEA==
' . "-----END CERTIFICATE-----\n");
        my $cert = run("$openssl_bin x509 -in $tmp.crt");
        my $pub = run("$openssl_bin x509 -in $tmp.crt -noout -pubkey");
        # "Password for PFX" in Russian
        write_file("$tmp.psw", pack("H*", 'd09fd0b0d180d0bed0bbd18c20d0b4d0bbd18f20504658'));
        # [ name, PFX ]
        foreach my $test ([ 'A.2: encrypted key, kuznyechik-ctr-acpkm-omac',
'MIIFKwIBAzCCBMQGCSqGSIb3DQEHAaCCBLUEggSxMIIErTCCAswGCSqGSIb3DQEH
AaCCAr0EggK5MIICtTCCArEGCyqGSIb3DQEMCgEDoIICSjCCAkYGCiqGSIb3DQEJ
FgGgggI2BIICMjCCAi4wggHboAMCAQICBAGMuoQwCgYIKoUDBwEBAwIwODENMAsG
A1UEChMEVEsyNjEnMCUGA1UEAxMeQ0EgVEsyNjogR09TVCAzNC4xMC0xMiAyNTYt
Yml0MB4XDTAxMDEwMTAwMDAwMFoXDTQ5MTIzMTAwMDAwMFowOzENMAsGA1UEChME
VEsyNjEqMCgGA1UEAxMhT1JJR0lOQVRPUjogR09TVCAzNC4xMC0xMiA1MTItYml0
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAQOBhAAEgYC0i7davCkOGGVcYqFP
tS1fUIROzB0fYARIe0tclTRpare/qzRuVRapqzzO+K21LDpYVfDPs2Sqa13ZN+Ts
/JUlv59qCFB2cYpFyB/0kh4+K79yvz7r8+4WE0EmZf8T3ae/J1Jo6xGunecH1/G4
hMts9HYLnxbwJDMNVGuIHV6gzqOBhzCBhDBjBgNVHSMEXDBagBSsbA5MRGaiQpbi
nwk7JWbzy6RTKqE8pDowODENMAsGA1UEChMEVEsyNjEnMCUGA1UEAxMeQ0EgVEsy
NjogR09TVCAzNC4xMC0xMiAyNTYtYml0ggQBjLqBMB0GA1UdDgQWBBR+BlcJmAyt
awioV+55AFg6ydegpDAKBggqhQMHAQEDAgNBAApeqfHQG6YvR5Pt5oDMiNFiIdey
K5a0qf5gdBe2czLfF1A9Q8M9ya658Xl53zLzgOQXVCfYQsg4DFQBrPyHBBAxVDAj
BgkqhkiG9w0BCRUxFgQUeVV0+dS25MICJChpmGc/8AoUwE0wLQYJKoZIhvcNAQkU
MSAeHgBwADEAMgBGAHIAaQBlAG4AZABsAHkATgBhAG0AZTCCAdkGCSqGSIb3DQEH
AaCCAcoEggHGMIIBwjCCAb4GCyqGSIb3DQEMCgECoIIBVzCCAVMwWQYJKoZIhvcN
AQUNMEwwKQYJKoZIhvcNAQUMMBwECKf4N7NMwugqAgIIADAMBggqhQMHAQEEAgUA
MB8GCSqFAwcBAQUCAjASBBAlmt2WDfaPJlsAs0mLKglzBIH1DMvEacbbWRNDVSnX
JLWygYrKoipdOjDA/2HEnBZ34uFOLNheUqiKpCPoFpbR2GBiVYVTVK9ibiczgaca
EQYzDXtcS0QCZOxpKWfteAlbdJLC/SqPurPYyKi0MVRUPROhbisFASDT38HDH1Dh
0dL5f6ga4aPWLrWbbgWERFOoOPyh4DotlPF37AQOwiEjsbyyRHq3HgbWiaxQRuAh
eqHOn4QVGY92/HFvJ7u3TcnQdLWhTe/lh1RHLNF3RnXtN9if9zC23laDZOiWZplU
yLrUiTCbHrtn1RppPDmLFNMt9dJ7KKgCkOi7Zm5nhqPChbywX13wcfYxVDAjBgkq
hkiG9w0BCRUxFgQUeVV0+dS25MICJChpmGc/8AoUwE0wLQYJKoZIhvcNAQkUMSAe
HgBwADEAMgBGAHIAaQBlAG4AZABsAHkATgBhAG0AZTBeME4wCgYIKoUDBwEBAgME
QAkBKw4ihn7pSIYTEhu0bcvTPZjI3WgVxCkUVlOsc80G69EKFEOTnObGJGSKJ51U
KkOsXF0a7+VBZf3BcVVQh9UECIVEtO+VpuskAgIIAA==
' ],
                          [ 'A.3: encrypted key and certificate, magma-ctr-acpkm, magma-ctr-acpkm-omac',
'MIIFjAIBAzCCBSUGCSqGSIb3DQEHAaCCBRYEggUSMIIFDjCCA0EGCSqGSIb3DQEH
BqCCAzIwggMuAgEAMIIDJwYJKoZIhvcNAQcBMFUGCSqGSIb3DQEFDTBIMCkGCSqG
SIb3DQEFDDAcBAgUuSVGsSwGjQICCAAwDAYIKoUDBwEBBAIFADAbBgkqhQMHAQEF
AQIwDgQM9Hk3dagtS48+G/x+gIICwWGPqxxN+sTrKbruRf9R5Ya9cf5AtO1frqMn
f1eULfmZmTg/BdE51QQ+Vbnh3v1kmspr6h2+e4Wli+ndEeCWG6A6X/G22h/RAHW2
YrVmf6cCWxW+YrqzT4h/8RQL/9haunD5LmHPLVsYrEai0OwbgXayDSwARVJQLQYq
sLNmZK5ViN+fRiS5wszVJ3AtVq8EuPt41aQEKwPy2gmH4S6WmnQRC6W7aoqmIifF
PJENJNn5K2M1J6zNESs6bFtYNKMArNqtvv3rioY6eAaaLy6AV6ljsekmqodHmQjv
Y4eEioJs0xhpXhZY69PXT+ZBeHv6MSheBhwXqxAd1DqtPTafMjNK8rqKCap9TtPG
vONvo5W9dgwegxRRQzlum8dzV4m1W9Aq4W7t8/UcxDWRz3k6ijFPlGaA9+8ZMTEO
RHhBRvM6OY2/VNNxbgxWfGYuPxpSi3YnCZIPmBEe5lU/Xv7KjzFusGM38F8YR61k
4/QNpKI1QUv714YKfaUQznshGGzILv1NGID62pl1+JI3vuawi2mDMrmkuM9QFU9v
/kRP+c2uBHDuOGEUUSNhF08p7+w3vxplatGWXH9fmIsPBdk2f3wkn+rwoqrEuijM
I/bCAylU/M0DMKhAo9j31UYSZdi4fsfRWYDJMq/8FPn96tuo+oCpbqv3NUwpZM/8
Li4xqgTHtYw/+fRG0/P6XadNEiII/TYjenLfVHXjAHOVJsVeCu/t3EsMYHQddNCh
rFk/Ic2PdIQOyB4/enpW0qrKegSbyZNuF1WI4zl4mI89L8dTQBUkhy45yQXZlDD8
k1ErYdtdEsPtz/4zuSpbnmwCEIRoOuSXtGuJP+tbcWEXRKM2UBgi3qBjpn7DU18M
tsrRM9pDdadl8mT/Vfh9+B8dZBZVxgQu70lMPEGexbUkYHuFCCnyi9J0V92StbIz
Elxla1VebjCCAcUGCSqGSIb3DQEHAaCCAbYEggGyMIIBrjCCAaoGCyqGSIb3DQEM
CgECoIIBQzCCAT8wVQYJKoZIhvcNAQUNMEgwKQYJKoZIhvcNAQUMMBwECP0EQk0O
1twvAgIIADAMBggqhQMHAQEEAgUAMBsGCSqFAwcBAQUBATAOBAzwxSqgAAAAAAAA
AAAEgeUqj9mI3RDfK5hMd0EeYws7foZK/5ANr2wUhP5qnDjAZgn76lExJ+wuvlnS
9PChfWVugvdl/9XJgQvvr9Cu4pOh4ICXplchcy0dGk/MzItHRVC5wK2nTxwQ4kKT
kG9xhLFzoD16dhtqX0+/dQg9G8pE5EzCBIYRXLm1Arcz9k7KVsTJuNMjFrr7EQuu
Tr80ATSQOtsq50zpFyrpznVPGCrOdIjpymZxNdvw48bZxqTtRVDxCYATOGqz0pwH
ClWULHD9LIajLMB2GhBKyQw6ujIlltJs0T+WNdX/AT2FLi1LFSS3+Cj9MVQwIwYJ
KoZIhvcNAQkVMRYEFHlVdPnUtuTCAiQoaZhnP/AKFMBNMC0GCSqGSIb3DQEJFDEg
Hh4AcAAxADIARgByAGkAZQBuAGQAbAB5AE4AYQBtAGUwXjBOMAoGCCqFAwcBAQID
BEDp4e22JmXdnvR0xA99yQuzQuJ8pxBeOpsLm2dZQqt3Fje5zqW1uk/7VOcfV5r2
bKm8nsLOs2rPT8hBOoeAZvOIBAjGIUHw6IjG2QICCAA=
' ]) {
            my ($name, $pfx) = @$test;
            my $cmd = "$openssl_bin pkcs12 -in $tmp.dat -passin file:$tmp.psw";
            write_file("$tmp.dat", decode_base64($pfx));
            write_file("$tmp.prv", scalar(run("$cmd -nodes -nocerts")));
            is(run("$openssl_bin pkey -in $tmp.prv -pubout"), $pub, "RFC 9548 $name: key");
            like(run("$cmd -nokeys"), qr/\Q$cert\E/, "RFC 9548 $name: certificate");
        }
    }
};

is(\@failed_commands, [], "exit codes of all the commands");

unlink map { "$tmp$_" } qw(.cnf .dat .prv .pub .sig .req .crt .crl -A.prv -A.pub -B.prv -B.pub .psw);
