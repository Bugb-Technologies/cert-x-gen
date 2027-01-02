#!/usr/bin/env perl
# @id: d-perl
# @name: d perl
# @severity: high
use HTTP::Tiny;
my $r=HTTP::Tiny->new->get("http://$ENV{CERT_X_GEN_TARGET_HOST}:$ENV{CERT_X_GEN_TARGET_PORT}/debug");
print $r->{content} =~ /CXG-MARKER/ ? '[{"title":"debug page","severity":"high","description":"marker"}]' : '[]', "\n";
