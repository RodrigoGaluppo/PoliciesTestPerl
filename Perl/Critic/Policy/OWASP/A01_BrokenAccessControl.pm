package Perl::Critic::Policy::OWASP::A01_BrokenAccessControl;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Possible broken access control: world-writable files or umask(0)';
use constant EXPL => 'Avoid world-writable permissions and disabling umask; enforce least privilege';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a01) }
sub applies_to       { return 'PPI::Token::Word' }

sub violates {
    my ($self, $word, $doc) = @_;
    my $c = $word->content;

    # chmod 0777 or umask 0
    if ($c =~ /\A(?:chmod|umask)\z/) {
        my $stmt = $word->statement->content;
        if ($stmt =~ /chmod\s*\([^)]*0?777|umask\s*\(\s*0\s*\)/) {
            return $self->violation(DESC, EXPL, $word);
        }
    }

    # opening files with 0777 (octal) provided
    if ($c eq 'open') {
        my $stmt = $word->statement->content;
        if ($stmt =~ /,.*0?777\)/) {
            return $self->violation(DESC, EXPL, $word);
        }
    }

    return;
}
1;
