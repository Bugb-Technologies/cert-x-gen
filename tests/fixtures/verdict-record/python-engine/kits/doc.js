// @attach_scheme: path
// @id: doc-idor
// @vuln_class: idor
// @requires_identities: {"owner": "alice", "attacker": "bob"}
async function cxgProbe(cxg) {
  await cxg.fetchAs(cxg.identities.owner.index, '/api/doc/1');
  const r = await cxg.fetchAs(cxg.identities.attacker.index, '/api/doc/1');
  return [{id: 'doc-1', confirmed: false, endpoint: 'GET /api/doc/1', description: 'bob reads alice doc',
    evidence: {outcome: r.status === 200 ? 'confirmed' : 'refuted', status: r.status}}];
}
