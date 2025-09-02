package Perl::Critic::Policy::OWASP::A09_LoggingMonitoring;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Exceptions swallowed or no proper logging / monitoring';
use constant EXPL => 'Don’t swallow exceptions silently; log important security events and validate eval results';

sub default_severity { return $SEVERITY_MEDIUM }
sub default_themes   { return qw(security owasp owasp-a09) }
sub applies_to       { return 'PPI::Token::Word' }

sub violates {
    my ($self, $word, $doc) = @_;
    return if $word->content ne 'eval';
    # simple heuristic: eval { ... }; with no check for $@ in the same statement
    my $stmt = $word->statement->content;
    if ($stmt =~ /\beval\b/ && $stmt !~ /\$@/ && $stmt !~ /\bwarn\b|\blogger|log\(/i) {
        return $self->violation(DESC, EXPL, $word);
    }
    return;
}
1;
