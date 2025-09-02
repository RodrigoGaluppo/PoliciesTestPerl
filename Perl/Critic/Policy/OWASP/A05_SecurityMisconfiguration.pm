package Perl::Critic::Policy::OWASP::A05_SecurityMisconfiguration;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Potential insecure configuration (e.g. disabling SSL verification)';
use constant EXPL => 'Do not disable SSL hostname verification; do not set insecure SSL env vars';

sub default_severity { return $SEVERITY_MEDIUM }
sub default_themes   { return qw(security owasp owasp-a05) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;

    # detect disabling LWP SSL verify or environment var turning off verification
    my $text = $doc->content;
    if ($text =~ /\$ua->ssl_opts\s*\(\s*verify_hostname\s*=>\s*0\s*\)/) {
        return $self->violation(DESC, EXPL, $elem);
    }
    if ($text =~ /\$ENV\{\s*['"]?PERL_LWP_SSL_VERIFY_HOSTNAME['"]?\s*\}\s*[:=]\s*0/) {
        return $self->violation(DESC, EXPL, $elem);
    }

    return;
}
1;
