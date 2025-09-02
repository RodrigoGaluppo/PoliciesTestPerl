package Perl::Critic::Policy::OWASP::A02_WeakCrypto;
use strict; use warnings;
use parent 'Perl::Critic::Policy';
use Perl::Critic::Utils qw(:severities);
use constant DESC => 'Use of weak crypto or RNG for secrets';
use constant EXPL => 'Do not use MD5/SHA1 or rand() for secrets; use Crypt::PBKDF2 / bcrypt / Argon2 and a CSPRNG';

sub default_severity { return $SEVERITY_HIGH }
sub default_themes   { return qw(security owasp owasp-a02) }
sub applies_to       { return 'PPI::Element' }

sub violates {
    my ($self, $elem, $doc) = @_;

    # use Digest::MD5 or sha1 detection
    my $uses = $doc->find('PPI::Token::Word') || [];
    foreach my $u (@$uses) {
        if ($u->content eq 'use') {
            my $next = $u->snext_sibling;
            if ($next && $next->content =~ /\b(?:Digest::MD5|Digest::SHA1|MD5)\b/) {
                return $self->violation(DESC, EXPL, $next);
            }
        }
        # direct calls to md5_hex / sha1
        if ($u->content =~ /\A(?:md5|md5_hex|sha1|sha1_hex)\z/) {
            return $self->violation(DESC, EXPL, $u);
        }
        # rand used in assignment to token/secret-like var
        if ($u->content eq 'rand') {
            my $parent = $u->parent;
            if ($parent && $parent->content =~ /\$(?:\w*(?:token|secret|nonce|pass|password)\w*)\s*=/i) {
                return $self->violation(DESC, EXPL, $u);
            }
        }
    }

    return;
}
1;
