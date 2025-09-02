package Perl::Critic::Policy::OWASP::A03_Injection;
use strict;
use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Possible injection: interpolated backticks, stringy system/exec, or /e regex';
use constant EXPL => 'Avoid interpolating user input into commands/regexes; use parameterized DB calls or list form system/exec';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a03) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;

    # backticks / qx with interpolation
    my $backticks = $doc->find('PPI::Token::QuoteLike::Backtick') || [];
    foreach my $bt (@$backticks) {
        return $self->violation(DESC, EXPL, $bt) if $bt->content =~ /[\$\@\%]/;
    }

    # system/exec with single-string arg that may interpolate
    my $words = $doc->find('PPI::Token::Word') || [];
    foreach my $w (@$words) {
        if ($w->content =~ /\A(?:system|exec)\z/) {
            my $parent = $w->parent or next;
            my @children = $parent->schildren;
            # find the first argument token after the word
            for my $i (0..$#children-1) {
                if ($children[$i] == $w) {
                    my $arg = $children[$i+1];
                    if ($arg && $arg->isa('PPI::Token::Quote') && $arg->content =~ /[\$\@\%]/) {
                        return $self->violation(DESC, EXPL, $w);
                    }
                }
            }
        }
    }

    # regex with /e modifier
    my $regexes = $doc->find('PPI::Token::Regexp') || [];
    foreach my $re (@$regexes) {
        if ($re->content =~ /[msixpodualngc]*e\b/) {
            return $self->violation(DESC, EXPL, $re);
        }
    }

    return; # no violation
}
1;
