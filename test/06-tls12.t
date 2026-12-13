#!/usr/bin/perl
use strict;
use warnings;
use Test2::V0;
use Cwd 'abs_path';
use FindBin;
use lib "$FindBin::Bin";
use File::Temp qw(tempfile);
use JSON::PP;
use ProcessInteractor;
use Utils;

skip_all('Only for provider') unless $ARGV[0] eq 'provider';
skip_all('Enable with GOST_PROVIDER_ENABLE_ONLINE_TESTS=1')
  unless $ENV{GOST_PROVIDER_ENABLE_ONLINE_TESTS};

skip_all('Test skipped. Use patched openssl to run the test. Set env variable TLS12_PATCHED_OPENSSL to run the test.')
    unless $ENV{TLS12_PATCHED_OPENSSL};

my $openssl_bin = $ENV{OPENSSL_PROGRAM} || "openssl";

# s_client fully buffers its stdout when piped, so the handshake progress
# cannot be detected mid-stream. Fixed waits are used instead:
# let the handshake complete, send the request, let the response arrive.
my $handshake_wait = 5;
my $response_wait = 3;

my $config_dir = abs_path("$FindBin::Bin/tls12-configs");
my @tests = make_test_plan($config_dir);

plan tests => scalar @tests;

for my $t (@tests) {
    my @cmd = (
        $openssl_bin, "s_client",
        "-connect", "$t->{host}:$t->{port}", "-tls1_2",
        "-cipher", $t->{ciphersuite},
        "-cert", $t->{cert},
        "-key", $t->{key},
        "-no_ign_eof",
    );

    my $cmdline = join(" ", @cmd);
    note($cmdline);

    my ($output, $rc, $success) = ('', -1, 0);
    ($output, $rc) = run_sclient($cmdline, $t->{host});
    # Success = handshake completed (session block with "Verify return code"
    # was printed; the verification result itself is not checked) and the
    # server answered the HTTP request.
    if (($rc == 0)
        and ($output =~ /Verify return code/m)
        and ($output =~ /HTTP\/1\.[01] \d{3}/m)) {
        $success = 1;
    }
    my $info = "TLS1.2 to $t->{host}:$t->{port} cipher=$t->{ciphersuite}, rc=$rc";
    is($success, 1, $info) or diag($output);
}

sub run_sclient {
    my ($cmdline, $host) = @_;

    my $proc = ProcessInteractor->new(
        cmdline => $cmdline,
        start_timeout => 30,
        read_timeout => 5,
        # Limits a hung s_client (e.g. unresponsive server); on success
        # wait_for_exit() returns as soon as the process exits.
        exit_timeout => 30
    );
    $proc->_start_process();

    # Let the handshake complete, then send the request. The request must
    # be sent after the handshake: the server ignores application data
    # sent too early.
    sleep($handshake_wait);
    my (undef, $resp) = $proc->interact(
        "GET / HTTP/1.1\r\nHost: $host\r\n\r\n",
        sub { $_[0] =~ /HTTP\/1\.[01] \d{3}/m });

    # Let the response arrive before closing stdin.
    sleep($response_wait);
    $proc->close_stdin();

    (undef, my $out, my $exitcode) = $proc->wait_for_exit();
    return ($out . $resp, $exitcode);
}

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
