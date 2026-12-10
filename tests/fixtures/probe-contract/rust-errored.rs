// @id: rust-errored
// @name: rust declared errored
// @author: CERT-X-GEN
// @severity: info
// @description: Declares an errored execution status without findings.
// @tags: cli, probe, diagnostic
// @target_kinds: cli
// @oracles: property
fn main() {
    println!("{{\"findings\":[],\"metadata\":{{\"status\":\"errored\",\"detail\":\"rust declared errored\"}}}}");
}
