#!/usr/bin/perl
use strict;
use warnings;
use Test2::V0;
use Cwd 'abs_path';
use FindBin;
use lib "$FindBin::Bin";
use File::Temp qw(tempfile);
use JSON::PP;
use Utils;

skip_all('Only for provider') unless $ARGV[0] eq 'provider';
# s_client runs through sh, and ProcessInteractor.pm waits for its output with
# select() on pipes: neither is there in Perl of Windows
skip_all('Not on Windows: needs sh and select() on pipes') if $^O eq 'MSWin32';
skip_all('Enable with GOST_PROVIDER_ENABLE_ONLINE_TESTS=1')
  unless $ENV{GOST_PROVIDER_ENABLE_ONLINE_TESTS};

skip_all('Test skipped. Use patched openssl to run the test. Set env variable TLS12_PATCHED_OPENSSL to run the test.')
    unless $ENV{TLS12_PATCHED_OPENSSL};

my $openssl_bin = $ENV{OPENSSL_PROGRAM} || "openssl";

my $config_dir = abs_path("$FindBin::Bin/tls12-configs");
my @tests = make_test_plan($config_dir);

plan tests => scalar @tests;

for my $t (@tests) { SKIP: {
    # An outage of the server is not an error of ours
    my $silent = Utils::skip_server($t->{host}, $t->{port}, '1.2');
    skip($silent) if $silent;

    my @cmd = (
        $openssl_bin, "s_client",
        "-connect", "$t->{host}:$t->{port}", "-tls1_2",
        "-cipher", $t->{ciphersuite},
        "-cert", $t->{cert},
        "-key", $t->{key},
        "-no_ign_eof",
        # the steps of the handshake go to stderr, it is not buffered: the
        # log shows where it stopped if s_client is killed
        "-state",
    );

    my $cmdline = join(" ", @cmd);
    note($cmdline);

    my ($output, $rc, $success) = ('', -1, 0);
    ($output, $rc) = Utils::https_get($cmdline, $t->{host});
    # Success = handshake completed (session block with "Verify return code"
    # was printed; the verification result itself is not checked) and the
    # server answered the HTTP request.
    if (($rc == 0)
        and ($output =~ /Verify return code/m)
        and ($output =~ /HTTP\/1\.[01] \d{3}/m)) {
        $success = 1;
    }
    if (!$success and $silent = Utils::skip_server($t->{host}, $t->{port}, '1.2', 1)) {
        diag($output);
        skip($silent);
    }
    my $info = "TLS1.2 to $t->{host}:$t->{port} cipher=$t->{ciphersuite}, rc=$rc";
    is($success, 1, $info) or diag($output);
} }

sub read_file {
    my ($path) = @_;
    open my $fh, '<', $path;
    local $/;
    return <$fh>;
}

sub write_temp_file {
    my ($data, $suffix, $template) = @_;
    my ($fh, $filename) = tempfile(
        TEMPLATE => ($template || "tls12_$$\_" . time . "_XXXXXXXX"),
        DIR => "$FindBin::Bin",
        SUFFIX => $suffix,
        UNLINK => 1,
    );
    binmode($fh, ":utf8");
    print $fh $data;
    close $fh;
    return $filename;
}

sub load_endpoint_tests {
    my ($conf) = @_;
    my @tests;

    if ($conf->{skip} == 1) {
        return @tests;
    }

    my $host = $conf->{host};
    my $port = $conf->{port} // 443;
    my @ciphersuites = @{$conf->{ciphersuites}};
    my @users = @{$conf->{user} // []};

    for my $user (@users) {
        my $cert = join("\n", @{$user->{cert}});
        my $key = join("\n", @{$user->{key}});
        my $label = ($user->{sigalg} // '') ne '' ? $user->{sigalg} : 'default';
        $user->{cert_file} = write_temp_file($cert, '.pem',
            "tls12_usercert_" . $label . "_XXXX");
        $user->{key_file} = write_temp_file($key, '.pem',
            "tls12_userkey_" . $label . "_XXXX");
    }

    my $it = Utils::cartesian_product_iterator(\@ciphersuites, \@users);

    while (my $combination = $it->()) {
        my ($ciphersuite, $user) = @$combination;

        push @tests,
          {
            host => $host,
            port => $port,
            ciphersuite => $ciphersuite,
            cert => $user->{cert_file},
            key => $user->{key_file},
          };
    }

    return @tests;
}

sub make_test_plan {
    my ($config_dir) = @_;

    opendir(my $dh, $config_dir)
      or skip_all("Directory $config_dir is not found");
    my @config_files = grep { /\.json$/ && -f "$config_dir/$_" } readdir($dh);
    closedir($dh);
    skip_all("Directory $config_dir has no test configs") unless @config_files;

    my @tests;
    for my $config_file (@config_files) {
        my $data = read_file("$config_dir/$config_file");
        my $config = JSON::PP->new->utf8->decode($data);
        for my $server (@$config) {
            push @tests, load_endpoint_tests($server);
        }
    }

    return @tests;
}
