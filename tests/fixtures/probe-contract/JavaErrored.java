// @id: java-errored
// @name: java declared errored
// @author: CERT-X-GEN
// @severity: info
// @description: Declares an errored execution status without findings.
// @tags: cli, probe, diagnostic
// @target_kinds: cli
// @oracles: property
public class JavaErrored {
    public static void main(String[] args) {
        System.out.println("{\"findings\":[],\"metadata\":{\"status\":\"errored\",\"detail\":\"java declared errored\"}}");
    }
}
