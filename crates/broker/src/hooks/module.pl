# Calls one subroutine of a module for a hook, with what stands on standard
# input. Prints one line of JSON.
use strict; use warnings; use JSON::PP ();
my ($module, $name) = @ARGV;
my $json = JSON::PP->new->utf8->allow_nonref->allow_blessed->convert_blessed;
my $input = $json->decode(do { local $/; <STDIN> });
# What the module prints itself is not the answer.
open my $answer, '>&', \*STDOUT or die; open STDOUT, '>&', \*STDERR or die;
my @got = eval {
    (my $file = "$module.pm") =~ s{::}{/}g;
    require $file;
    my $code = $module->can($name) or die "$module has no subroutine “$name”\n";
    $code->(@{$input});
};
my $error = $@;
print {$answer} $json->encode({ got => \@got, error => "$error" }), "\n";
close $answer;
