#!/usr/bin/perl

use strict;
use warnings;

use Test::More;
use Test::FailWarnings;
use Test::Exception;

use Digest::SHA  ();
use MIME::Base64 ();

use Net::ACME2::LetsEncrypt ();
use Net::ACME2::Challenge::dns_account_01 ();

# Same key used in dns_01 and tls_alpn_01 tests.
my $acct_key = <<END;
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHBOiMfg60yZ+A+UTrjNMe+RfcQEG3UsmmWpVC5q4czuoAoGCCqGSM49
AwEHoUQDQgAEhTlS9jCZzPmQPkonJm27t7uhdfJeK2G+MnRHjhQPxGXQD5/xeLjg
TvxmFz90oI8SVqB1KaL7CHrAwkm706Msiw==
-----END EC PRIVATE KEY-----
END

my $acme = Net::ACME2::LetsEncrypt->new( key => $acct_key );

my $challenge = Net::ACME2::Challenge::dns_account_01->new(
    token  => 'evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA',
    type   => 'dns-account-01',
    status => 'pending',
    url    => 'https://example.com/acme/chall/dns-account-01',
);

# get_record_name() requires an ACME instance (unlike dns_01).
dies_ok(
    sub { $challenge->get_record_name() },
    'get_record_name() dies without ACME instance',
);

# Compute expected account label: base64url of first 10 bytes of
# the binary JWK thumbprint (per draft-ietf-acme-scoped-dns-challenges).
my $key_authz = $acme->make_key_authorization($challenge);
my (undef, $thumbprint_b64u) = split /\./, $key_authz, 2;
my $thumbprint_bin = MIME::Base64::decode_base64url($thumbprint_b64u);
my $account_label  = MIME::Base64::encode_base64url(
    substr($thumbprint_bin, 0, 10)
);

my $expected_name = "_${account_label}._acme-challenge";

is(
    $challenge->get_record_name($acme),
    $expected_name,
    'get_record_name() returns account-scoped label',
);

# The name must start with _ and contain ._acme-challenge.
like(
    $challenge->get_record_name($acme),
    qr/\A_[A-Za-z0-9_-]+\._acme-challenge\z/,
    'get_record_name() matches expected format',
);

# The account label portion must be a valid base64url string.
my ($label) = $challenge->get_record_name($acme) =~ /\A_([^.]+)\./;
like(
    $label,
    qr/\A[A-Za-z0-9_-]+\z/,
    'account label is valid base64url',
);

# Verify the name differs from dns_01.
require Net::ACME2::Challenge::dns_01;
isnt(
    $challenge->get_record_name($acme),
    Net::ACME2::Challenge::dns_01->get_record_name(),
    'dns-account-01 record name differs from dns-01',
);

# get_record_value() requires an ACME instance.
dies_ok(
    sub { $challenge->get_record_value() },
    'get_record_value() dies without ACME instance',
);

# Compute expected value manually: base64url(sha256(key_authorization)).
my $expected_value = MIME::Base64::encode_base64url(
    Digest::SHA::sha256($key_authz)
);

is(
    $challenge->get_record_value($acme),
    $expected_value,
    'get_record_value() returns base64url-encoded SHA-256 of key authorization',
);

# Verify the value looks like a base64url string (no padding, no +/).
like(
    $challenge->get_record_value($acme),
    qr/\A[A-Za-z0-9_-]+\z/,
    'get_record_value() output is valid base64url (no padding or special chars)',
);

# Different keys produce different record names.
my $other_key = <<END;
-----BEGIN RSA PRIVATE KEY-----
MIICWwIBAAKBgQCkOYWppsEFfKHqIntkpUjmuwnBH3sRYP00YRdIhrz6ypRpxX6H
c2Q0IrSprutu9/dUy0j9a96q3kRa9Qxsa7paQj7xtlTWx9qMHvhlrG3eLMIjXT0J
4+MSCw5LwViZenh0obBWcBbnNYNLaZ9o31DopeKcYOZBMogF6YqHdpIsFQIDAQAB
AoGAN7RjSFaN5qSN73Ne05bVEZ6kAmQBRLXXbWr5kNpTQ+ZvTSl2b8+OT7jt+xig
N3XY6WRDD+MFFoRqP0gbvLMV9HiZ4tJ/gTGOHesgyeemY/CBLRjP0mvHOpgADQuA
+VBZmWpiMRN8tu6xHzKwAxIAfXewpn764v6aXShqbQEGSEkCQQDSh9lbnpB/R9+N
psqL2+gyn/7bL1+A4MJwiPqjdK3J/Fhk1Yo/UC1266MzpKoK9r7MrnGc0XjvRpMp
JX8f4MTbAkEAx7FvmEuvsD9li7ylgnPW/SNAswI6P7SBOShHYR7NzT2+FVYd6VtM
vb1WrhO85QhKgXNjOLLxYW9Uo8s1fNGtzwJAbwK9BQeGT+cZJPsm4DpzpIYi/3Zq
WG2reWVxK9Fxdgk+nuTOgfYIEyXLJ4cTNrbHAuyU8ciuiRTgshiYgLmncwJAETZx
KQ51EVsVlKrpFUqI4H72Z7esb6tObC/Vn0B5etR0mwA2SdQN1FkKrKyU3qUNTwU0
K0H5Xm2rPQcaEC0+rwJAEuvRdNQuB9+vzOW4zVig6HS38bHyJ+qLkQCDWbbwrNlj
vcVkUrsg027gA5jRttaXMk8x9shFuHB9V5/pkBFwag==
-----END RSA PRIVATE KEY-----
END

my $other_acme = Net::ACME2::LetsEncrypt->new( key => $other_key );

isnt(
    $challenge->get_record_name($acme),
    $challenge->get_record_name($other_acme),
    'different account keys produce different record names',
);

# Verify type accessor returns the correct type.
is(
    $challenge->type(),
    'dns-account-01',
    'type() returns dns-account-01',
);

done_testing();
