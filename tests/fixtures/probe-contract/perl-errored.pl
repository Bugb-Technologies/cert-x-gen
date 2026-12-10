#!/usr/bin/env perl
# @id: perl-errored
# @name: perl declared errored
# @author: CERT-X-GEN
# @severity: info
# @description: Declares an errored execution status without findings.
# @tags: cli, probe, diagnostic
# @target_kinds: cli
# @oracles: property
print "{\"findings\":[],\"metadata\":{\"status\":\"errored\",\"detail\":\"perl declared errored\"}}\n";
