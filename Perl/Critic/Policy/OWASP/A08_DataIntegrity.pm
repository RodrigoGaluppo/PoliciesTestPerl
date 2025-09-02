package Perl::Critic::Policy::OWASP::A08_DataIntegrity;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Deserialization or code execution on untrusted data (Storable::thaw, eval of network data)';
use constant EXPL => 'Do not trust serialized input; validate signatures and use integrity checks before deserializing or executing';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a08) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;
    my $text = $doc->content;

    if ($text =~ /\bStorable::thaw\b/) {
        return $self->violation(DESC, EXPL, $elem);
    }
    if ($text =~ /eval\s*\(.*\b(fetch|get|read|readline|<>|HTTP)/i) {
        return $self->violation(DESC, EXPL, $elem);
    }
    return;
}
1;
