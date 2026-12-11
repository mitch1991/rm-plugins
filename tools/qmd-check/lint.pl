# Rejects a statement used directly as a property or handler value (`onX: if (c) a = b`), also when the statement
# starts on the next line. Comments are blanked first; `case x:` / `default:` labels are not bindings.
# Exit 0: clean, 3: found (line numbers on stdout), anything else: perl failed.
use strict;
use warnings;
local $/;
my $file = shift or die "usage: lint.pl <file>\n";
open(my $fh, '<', $file) or die "cannot open $file: $!\n";
my $s = <$fh>;
defined $s or die "cannot read $file\n";
$s =~ s{/\*.*?\*/}{ my $x = $&; $x =~ s/[^\n]/ /g; $x }gse;
$s =~ s{//[^\n]*}{ my $x = $&; $x =~ s/./ /g; $x }ge;
my $found = 0;
while ($s =~ /(?<![\w.])((?:on[A-Z]\w*|[a-z_]\w*(?:\.\w+)*))\s*:\s*(if|for|while|switch|try|var|let|const|return)\b/g) {
  my ($name, $kw, $start) = ($1, $2, $-[0]);
  next if $name eq 'default';
  my ($line) = substr($s, 0, $start) =~ /([^\n]*)\z/;
  next if $line =~ /\bcase\s[^:]*\z/;
  my $n = 1 + (() = substr($s, 0, $start) =~ /\n/g);
  print "line $n: $name: $kw\n";
  $found = 1;
}
exit($found ? 3 : 0);
