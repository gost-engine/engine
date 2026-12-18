package Utils;
use strict;
use warnings;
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

1;
