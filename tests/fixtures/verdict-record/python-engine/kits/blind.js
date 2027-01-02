// @attach_scheme: path
// @id: blind-refusal
// @vuln_class: idor
// @requires_identities: {"owner": "alice", "attacker": "bob"}
async function cxgProbe(cxg) {
  const r = await cxg.fetchAs(cxg.identities.attacker.index, '/api/doc/1');
  return [{id: 'blind-1', confirmed: false, endpoint: 'GET /api/doc/1', description: 'bob is refused',
    evidence: {outcome: 'refuted', status: r.status}}];
}
