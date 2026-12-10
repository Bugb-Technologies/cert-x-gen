// @id: c-errored
// @name: c declared errored
// @author: CERT-X-GEN
// @severity: info
// @description: Declares an errored execution status without findings.
// @tags: cli, probe, diagnostic
// @target_kinds: cli
// @oracles: property
#include <stdio.h>

int main(void) {
    puts("{\"findings\":[],\"metadata\":{\"status\":\"errored\",\"detail\":\"c declared errored\"}}");
    return 0;
}
