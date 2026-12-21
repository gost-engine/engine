package Utils;
use strict;
use warnings;
use IO::Select;
use IO::Socket::IP;
use ProcessInteractor;

# # Implemented using ChatGPT
sub cartesian_product_iterator {
    my @arrays = @_;

    my $empty_result = sub {return};

    unless (@arrays) {
        return $empty_result;
    }

    for my $a (@arrays) {
        unless (@$a) {
            return $empty_result;
        }
    }

    my @idx = (0) x @arrays;
    my $done = 0;

    return sub {
        return if $done;
        my @current = map {$arrays[$_]->[$idx[$_]]} 0 .. $#arrays;

        # increment indices
        for (my $i = $#idx ; $i >= 0 ; $i--) {
            $idx[$i]++;
            if ($idx[$i] < @{$arrays[$i]}) {
                last;
            }
            else {
                $idx[$i] = 0;
                if ($i == 0) {$done = 1}
            }
        }
        return \@current;
    };
}

# s_client fully buffers its stdout when piped, so the handshake progress
# cannot be detected mid-stream. Fixed waits are used instead:
# let the handshake complete, send the request, let the response arrive.
my $handshake_wait = 5;
my $response_wait = 3;

# Run s_client and request a page, return its output and its exit code
sub https_get {
    my ($cmdline, $host) = @_;

    # If the server refuses the connection, s_client exits before the request:
    # go on to return its output with the reason.
    local $SIG{PIPE} = 'IGNORE';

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

# What CMS of OpenSSL can do with the keys and ciphers of a provider:
#   0 - signatures can be verified only
#   1 - also sign, and encrypt with a key that both sides have: OpenSSL 4.1
#   2 - also key transport, the encryption for a certificate: only with
#       patches/openssl-cms-*-4.0.patch, CMS_PATCHED_OPENSSL=1 says that
# CMS is complete with the engine, that is OpenSSL 3.
sub provider_cms_level {
    my ($openssl_bin) = @_;

    my ($major, $minor) = `$openssl_bin version` =~ /^OpenSSL (\d+)\.(\d+)/;
    return 0 if !defined $major || $major < 4;
    return 2 if $ENV{CMS_PATCHED_OPENSSL};
    return $major > 4 || $minor >= 1 ? 1 : 0;
}

# How long to wait for a server: for the connection and for the first answer
my $probe_timeout = 10;

# A ClientHello with the GOST algorithms of |version|: '1.2' or '1.3'. A
# server can answer a usual one and be silent to this: the GOST part behind
# its front end does not work.
sub _client_hello {
    my ($host, $version) = @_;
    my $ext = sub { pack("n n/a*", @_) };
    my $list = sub { pack("n/a*", pack("n*", @_)) };
    # GC256A ... GC512C
    my $groups = $list->(0x22 .. 0x28);
    # RFC 9367 and the codes of TLS 1.2 (RFC 9189)
    my @sigalgs = (0x0709 .. 0x070f, $version eq '1.2' ? (0xeeee, 0xefef, 0xeded) : ());
    my @ciphers = $version eq '1.2'
        ? (0xc100, 0xc101, 0xc102, 0x0081, 0xff85)
        : (0xc103, 0xc104, 0xc105, 0xc106);
    my $extensions = join('',
        # a server name cannot be an address
        $host =~ /^[\d.]+$|:/ ? () : $ext->(0, pack("n/a*", pack("C n/a*", 0, $host))),
        $ext->(10, $groups),
        $ext->(13, $list->(@sigalgs)),
        # TLS 1.3: no key share, the server asks for one (HelloRetryRequest)
        $version eq '1.3' ? ($ext->(43, pack("C/a*", pack("n", 0x0304))),
                             $ext->(51, pack("n/a*", ''))) : ());
    my $hello = pack("n a32 C/a* n/a* C/a* n/a*", 0x0303,
        join('', map { chr(int(rand(256))) } 1 .. 32), '',
        pack("n*", @ciphers), "\0", $extensions);
    my $handshake = pack("C C n/a*", 1, 0, $hello);
    return pack("C n n/a*", 22, 0x0301, $handshake);
}

# Why the server does not respond, undef if it does. Nothing of OpenSSL and of
# GOST is used here, so an error or a hang of our code is not taken for a
# silent server. Any answer is good: an alert, a closed connection.
sub server_is_silent {
    my ($host, $port, $version) = @_;

    my $socket = IO::Socket::IP->new(
        PeerHost => $host,
        PeerPort => $port,
        Type => SOCK_STREAM,
        Timeout => $probe_timeout
    ) or return "no connection: " . ($@ || $!);
    local $SIG{PIPE} = 'IGNORE';
    $socket->syswrite(_client_hello($host, $version));
    my $answer = IO::Select->new($socket)->can_read($probe_timeout);
    close $socket;
    return $answer ? undef
        : "connected, but there is no answer to a GOST ClientHello of TLS $version in $probe_timeout seconds";
}

# The output of the tests that pass is not shown in the CI. The warnings go to
# the file GOST_TEST_WARNINGS also, .github/script.sh shows them.
sub warn_skipped {
    my ($message) = @_;

    warn "# WARNING: $message\n";
    if ($ENV{GOST_TEST_WARNINGS} && open(my $fh, '>>', $ENV{GOST_TEST_WARNINGS})) {
        print $fh "$message\n";
        close $fh;
    }
}

# Returns why the tests with the server have to be skipped, undef if they do
# not. |version| of TLS: '1.2' or '1.3'. With |again| a server that did
# respond is asked once more.
my %silent;
sub skip_server {
    my ($host, $port, $version, $again) = @_;
    my $server = "$host:$port";

    if (!exists $silent{$server} || ($again && !defined $silent{$server})) {
        my $reason = server_is_silent($host, $port, $version);
        $silent{$server} = defined $reason ? "$server does not respond ($reason)" : undef;
        warn_skipped("TLS tests are skipped: $silent{$server}") if defined $reason;
    }
    return $silent{$server};
}

1;
