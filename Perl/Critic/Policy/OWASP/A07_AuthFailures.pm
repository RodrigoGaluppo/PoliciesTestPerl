package Perl::Critic::Policy::OWASP::A07_AuthFailures;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Possible authentication issues: hard-coded credentials or weak hashing for passwords';
use constant EXPL => 'Do not hard-code credentials; store secrets in secure vaults and use strong password hashing';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a07) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;
    my $text = $doc->content;

    # literals assigned to password-like variables
    if ($text =~ /\$(?:password|passwd|pwd|api_key|secret|token)\b\s*=\s*['"][^'"]{1,}$/i) {
        return $self->violation(DESC, EXPL, $elem);
    }

    # MD5/SHA1 used for passwords (already covered but double-check)
    if ($text =~ /\b(?:md5|sha1|md5_hex|sha1_hex)\b/) {
        return $self->violation(DESC, EXPL, $elem);
    }

    return;
}
1;
