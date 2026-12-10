// @id: cpp-errored
// @name: cpp declared errored
// @author: CERT-X-GEN
// @severity: info
// @description: Declares an errored execution status without findings.
// @tags: cli, probe, diagnostic
// @target_kinds: cli
// @oracles: property
#include <iostream>

int main() {
    std::cout << "{\"findings\":[],\"metadata\":{\"status\":\"errored\",\"detail\":\"cpp declared errored\"}}" << std::endl;
    return 0;
}
