// @id: go-errored
// @name: go declared errored
// @author: CERT-X-GEN
// @severity: info
// @description: Declares an errored execution status without findings.
// @tags: cli, probe, diagnostic
// @target_kinds: cli
// @oracles: property
package main

import "fmt"

func main() {
	fmt.Println("{\"findings\":[],\"metadata\":{\"status\":\"errored\",\"detail\":\"go declared errored\"}}")
}
