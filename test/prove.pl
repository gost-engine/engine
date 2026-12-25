#!/usr/bin/env perl
#
# prove through App::Prove, a module of Perl itself: what the prove script
# does. Some Perls have no prove script, only prove.bat (Strawberry Perl of
# the windows-11-arm image), and the PATH can have the prove of another perl.
use strict;
use warnings;
use App::Prove;

my $app = App::Prove->new;
$app->process_args(@ARGV);
exit($app->run ? 0 : 1);
