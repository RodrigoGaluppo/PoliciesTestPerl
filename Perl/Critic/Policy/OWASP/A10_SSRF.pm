package Perl::Critic::Policy::OWASP::A10_SSRF;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Network call using potentially user-controlled URL (possible SSRF)';
use constant EXPL => 'Validate and sanitize remote URLs; avoid direct calls to external hosts from user input';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a10) }
sub applies_to       { return 'PPI::Token::Word' }

sub violates {
    my ($self, $word, $doc) = @_;
    my $w = $word->content;

    # common HTTP client calls/methods
    return $self->violation(DESC, EXPL, $word) if $w =~ /\A(?:get|post|request|head)\z/ && $word->content =~ /\w/ && $word->snext_sibling && $word->snext_sibling->content =~ /\(/ && $word->statement->content =~ /\$\w/;

    # detect LWP::UserAgent->get / HTTP::Tiny->get with variable arg
    my $text = $word->statement->content;
    if ($text =~ /\b(?:LWP::UserAgent|HTTP::Tiny)\b/ && $text =~ /->\s*(?:get|post|request)\s*\(\s*\$/) {
        return $self->violation(DESC, EXPL, $word);
    }

    return;
}
1;
