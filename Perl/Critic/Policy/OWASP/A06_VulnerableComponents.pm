package Perl::Critic::Policy::OWASP::A06_VulnerableComponents;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Runtime installation or use of potentially outdated/unsafe components';
use constant EXPL => 'Avoid installing modules at runtime or invoking package managers from app code; keep dependencies pinned & scanned';

sub default_severity { return $SEVERITY_MEDIUM }
sub default_themes   { return qw(security owasp owasp-a06) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;
    my $text = $doc->content;

    # system("cpan ...") or system("cpanm ...")
    if ($text =~ /\bsystem\s*\(.*\b(?:cpan|cpanm|cpanminus)\b.*\)/) {
        return $self->violation(DESC, EXPL, $elem);
    }

    # dynamic eval "use $module" (runtime loading of arbitrary modules)
    if ($text =~ /eval\s*["']\s*use\s+\$[^\n]+["']/) {
        return $self->violation(DESC, EXPL, $elem);
    }

    return;
}
1;

