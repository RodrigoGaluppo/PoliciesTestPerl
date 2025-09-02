package Perl::Critic::Policy::OWASP::A04_InsecureDesign;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Hard-coded secrets or insecure default design (e.g., Access-Control-Allow-Origin: *)';
use constant EXPL => 'Avoid hard-coded keys & permissive defaults; use secure config stores and explicit origin lists';

sub default_severity { return $SEVERITY_MEDIUM }
sub default_themes   { return qw(security owasp owasp-a04) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;
    my $txt = $doc->content;

    # hard-coded API keys / tokens
    if ($txt =~ /\$(?:api_key|apikey|token|secret)\b\s*=\s*['"][A-Za-z0-9_\-]{8,}['"]/i) {
        return $self->violation(DESC, EXPL, $elem);
    }

    # permissive CORS header
    if ($txt =~ /Access-Control-Allow-Origin\s*:\s*\*/i || $txt =~ /set_header\s+['"]Access-Control-Allow-Origin['"].*\* /i) {
        return $self->violation(DESC, EXPL, $elem);
    }

    return;
}
1;
