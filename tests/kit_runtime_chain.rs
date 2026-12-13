//! `cxg.chain`: an EVM chain over JSON-RPC, with transactions cxg signs as each identity.
//! The stand-in node below checks every signature itself (EIP-155 chain id, recovered sender,
//! nonce) and keeps two contracts: one whose `setOwner` anyone may call, one that checks.
//! Skips when Node is missing.
#![cfg(unix)]

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const CHAIN_ID: u64 = 31337;
const OPEN: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GUARDED: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn address_of(key: &VerifyingKey) -> String {
    let point = key.to_encoded_point(false);
    format!("0x{}", hex::encode(&keccak(&point.as_bytes()[1..])[12..]))
}

fn word(address: &str) -> String {
    format!("0x{:0>64}", address.trim_start_matches("0x"))
}

/// One RLP item: (payload, is_list, rest).
fn rlp(b: &[u8]) -> (&[u8], bool, &[u8]) {
    let p = b[0];
    let long = |n: usize| -> usize { b[1..=n].iter().fold(0, |a, x| (a << 8) | *x as usize) };
    match p {
        0x00..=0x7f => (&b[..1], false, &b[1..]),
        0x80..=0xb7 => {
            let n = (p - 0x80) as usize;
            (&b[1..1 + n], false, &b[1 + n..])
        }
        0xb8..=0xbf => {
            let l = (p - 0xb7) as usize;
            let n = long(l);
            (&b[1 + l..1 + l + n], false, &b[1 + l + n..])
        }
        0xc0..=0xf7 => {
            let n = (p - 0xc0) as usize;
            (&b[1..1 + n], true, &b[1 + n..])
        }
        _ => {
            let l = (p - 0xf7) as usize;
            let n = long(l);
            (&b[1 + l..1 + l + n], true, &b[1 + l + n..])
        }
    }
}

fn rlp_items(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (item, _, rest) = rlp(b);
        out.push(item.to_vec());
        b = rest;
    }
    out
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let enc = |b: &[u8]| -> Vec<u8> {
        if b.len() == 1 && b[0] < 0x80 {
            b.to_vec()
        } else {
            assert!(b.len() < 56);
            let mut o = vec![0x80 + b.len() as u8];
            o.extend_from_slice(b);
            o
        }
    };
    let body: Vec<u8> = items.iter().flat_map(|i| enc(i)).collect();
    let mut o = if body.len() < 56 {
        vec![0xc0 + body.len() as u8]
    } else {
        let len = body.len().to_be_bytes();
        let first = len.iter().position(|x| *x != 0).unwrap();
        let mut o = vec![0xf7 + (8 - first) as u8];
        o.extend_from_slice(&len[first..]);
        o
    };
    o.extend(body);
    o
}

fn num(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, x| (a << 8) | u64::from(*x))
}

#[derive(Default)]
struct Node {
    nonces: HashMap<String, u64>,
    owners: HashMap<String, String>,
    receipts: HashMap<String, Value>,
    polls: HashMap<String, u32>,
    block: u64,
}

impl Node {
    /// What calling `data` on `to` as `from` does: Ok(new owner) or Err(revert reason).
    fn run(&self, from: &str, to: &str, data: &[u8]) -> Result<Option<String>, String> {
        if data.len() != 36 || data[..4] != keccak(b"setOwner(address)")[..4] {
            return Err("unknown function".into());
        }
        let owner = self.owners.get(to).ok_or("no contract")?;
        if to == GUARDED && from != owner {
            return Err("not owner".into());
        }
        Ok(Some(format!("0x{}", hex::encode(&data[16..36]))))
    }

    fn answer(&mut self, method: &str, params: &Value) -> Result<Value, (i64, String)> {
        match method {
            "eth_chainId" => Ok(json!(format!("0x{CHAIN_ID:x}"))),
            "eth_gasPrice" => Ok(json!("0x3b9aca00")),
            "eth_blockNumber" => Ok(json!(format!("0x{:x}", self.block))),
            "eth_getTransactionCount" => {
                let a = params[0].as_str().unwrap_or_default().to_lowercase();
                Ok(json!(format!(
                    "0x{:x}",
                    self.nonces.get(&a).copied().unwrap_or(0)
                )))
            }
            "eth_call" => {
                let to = params[0]["to"].as_str().unwrap_or_default().to_lowercase();
                let data = params[0]["data"].as_str().unwrap_or_default();
                if data == format!("0x{}", hex::encode(&keccak(b"owner()")[..4])) {
                    Ok(json!(word(&self.owners[&to])))
                } else {
                    Err((-32000, "unknown function".into()))
                }
            }
            "eth_estimateGas" => {
                let c = &params[0];
                let data = hex::decode(c["data"].as_str().unwrap_or("0x").trim_start_matches("0x"))
                    .unwrap_or_default();
                self.run(
                    &c["from"].as_str().unwrap_or_default().to_lowercase(),
                    &c["to"].as_str().unwrap_or_default().to_lowercase(),
                    &data,
                )
                .map(|_| json!("0xc350"))
                .map_err(|why| (3, format!("execution reverted: {why}")))
            }
            "eth_sendRawTransaction" => {
                let raw = hex::decode(
                    params[0]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("0x"),
                )
                .map_err(|_| (-32602, "not hex".into()))?;
                let (body, is_list, rest) = rlp(&raw);
                if !is_list || !rest.is_empty() {
                    return Err((-32602, "not one RLP list".into()));
                }
                let f = rlp_items(body);
                if f.len() != 9 {
                    return Err((-32602, format!("{} fields", f.len())));
                }
                let v = num(&f[6]);
                let recid = v.checked_sub(CHAIN_ID * 2 + 35).filter(|r| *r < 2).ok_or((
                    -32000,
                    "invalid chain id (not EIP-155 for this chain)".into(),
                ))?;
                let mut unsigned = f[..6].to_vec();
                unsigned.push(vec![(CHAIN_ID >> 8) as u8, CHAIN_ID as u8]);
                unsigned.push(vec![]);
                unsigned.push(vec![]);
                let hash = keccak(&rlp_encode_list(&unsigned));
                let mut rs = [0u8; 64];
                rs[32 - f[7].len()..32].copy_from_slice(&f[7]);
                rs[64 - f[8].len()..].copy_from_slice(&f[8]);
                let sig =
                    Signature::from_slice(&rs).map_err(|_| (-32000, "bad signature".into()))?;
                let key = VerifyingKey::recover_from_prehash(
                    &hash,
                    &sig,
                    RecoveryId::from_byte(recid as u8).unwrap(),
                )
                .map_err(|_| (-32000, "unrecoverable signature".into()))?;
                let from = address_of(&key);
                let nonce = self.nonces.get(&from).copied().unwrap_or(0);
                if num(&f[0]) != nonce {
                    return Err((-32000, format!("nonce {} is not {nonce}", num(&f[0]))));
                }
                self.nonces.insert(from.clone(), nonce + 1);
                self.block += 1;
                let to = format!("0x{}", hex::encode(&f[3]));
                let tx_hash = format!("0x{}", hex::encode(keccak(&raw)));
                let (status, logs) = match self.run(&from, &to, &f[5]) {
                    Ok(Some(owner)) => {
                        self.owners.insert(to.clone(), owner.clone());
                        (
                            1,
                            json!([{"address": to, "data": word(&owner),
                            "topics": [format!("0x{}", hex::encode(keccak(b"OwnerChanged(address)")))]}]),
                        )
                    }
                    _ => (0, json!([])),
                };
                self.receipts.insert(
                    tx_hash.clone(),
                    json!({"transactionHash": tx_hash, "status": format!("0x{status:x}"),
                        "blockNumber": format!("0x{:x}", self.block), "gasUsed": "0xa410",
                        "from": from, "to": to, "contractAddress": null, "logs": logs}),
                );
                Ok(json!(tx_hash))
            }
            "eth_getTransactionReceipt" => {
                let h = params[0].as_str().unwrap_or_default().to_string();
                // The first poll finds the transaction not yet mined.
                let n = self.polls.entry(h.clone()).or_default();
                *n += 1;
                Ok(if *n == 1 {
                    Value::Null
                } else {
                    self.receipts.get(&h).cloned().unwrap_or(Value::Null)
                })
            }
            other => Err((-32601, format!("method {other} not found"))),
        }
    }
}

fn serve(node: Arc<Mutex<Node>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let node = node.clone();
            std::thread::spawn(move || handle(stream, &node));
        }
    });
    port
}

fn handle(stream: TcpStream, node: &Mutex<Node>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut length = 0;
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            if h.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    length = v.trim().parse().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let answer = node
            .lock()
            .unwrap()
            .answer(req["method"].as_str().unwrap_or_default(), &req["params"]);
        let reply = match answer {
            Ok(result) => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": code, "message": message}})
            }
        }
        .to_string();
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
    }
}

fn cxg(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    c.current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env_remove("CXG_KIT_RUNTIME")
        .env("CXG_PYTHON", "/nonexistent/python");
    c
}

fn finding(report: &Value, id: &str) -> Value {
    for list in [
        "confirmed_findings",
        "ambiguous",
        "mitigation_verifications",
        "findings",
    ] {
        if let Some(f) = report[list]
            .as_array()
            .and_then(|a| a.iter().find(|f| f["id"] == id))
        {
            return f.clone();
        }
    }
    panic!("{id} is in no list: {report:#}")
}

/// bob takes ownership of `contract`, and cxg reads the owner back from the chain itself.
fn takeover(id: &str, contract: &str, alice: &str) -> String {
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: business_logic
// @requires_capability: chain
// @requires_identities: {{"attacker": "bob"}}
async function cxgProbe(cxg) {{
  const me = await cxg.chain.address();
  const data = await cxg.chain.encode('setOwner(address)', [me]);
  const read = await cxg.chain.encode('owner()');
  const r = await cxg.oracle.bizLogic({{field: 'result', invariant: {{equals: '{owner}'}},
    action: {{chain: {{tx: {{to: '{contract}', data}}}}}},
    readback: {{chain: {{method: 'eth_call', params: [{{to: '{contract}', data: read}}, 'latest']}}}}}});
  return [{{id: '{id}', confirmed: true, endpoint: 'setOwner on {contract}',
    description: 'anyone can take the contract', evidence: {{outcome: 'confirmed', me, oracle: r}}}}];
}}
"#,
        owner = word(alice)
    )
}

/// A transaction cxg signed belongs to the identity whose key signed it, a JSON-RPC read to
/// nobody; an ownership takeover is proven only by the owner cxg read back from the chain
/// after bob's own signed transaction, so a guarded contract stays unproven and a kit that
/// reads state itself proves nothing. No wallet key reaches a record.
#[test]
fn a_signed_transaction_and_a_chain_readback_prove_a_takeover() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let home = TempDir::new().unwrap();
    let keys: Vec<(&str, String)> = vec![
        ("alice", "11".repeat(32)),
        ("bob", format!("0x{}", "22".repeat(32))),
    ];
    let address: HashMap<&str, String> = keys
        .iter()
        .map(|(n, k)| {
            let key =
                SigningKey::from_slice(&hex::decode(k.trim_start_matches("0x")).unwrap()).unwrap();
            (*n, address_of(key.verifying_key()))
        })
        .collect();
    let node = Arc::new(Mutex::new(Node::default()));
    for c in [OPEN, GUARDED] {
        node.lock()
            .unwrap()
            .owners
            .insert(c.to_string(), address["alice"].clone());
    }
    let port = serve(node.clone());
    let target = format!("http://127.0.0.1:{port}");
    let auth = home.path().join("auth");
    for (name, key) in &keys {
        let file = home.path().join(format!("{name}.hex"));
        fs::write(&file, format!("{key}\n")).unwrap();
        let added = cxg(home.path())
            .args(["--disable-update-check", "auth", "--auth-dir"])
            .arg(&auth)
            .args([
                "add",
                "--profile",
                name,
                "--target",
                &target,
                "--wallet-key",
            ])
            .arg(&file)
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
        assert!(
            String::from_utf8_lossy(&added.stderr).contains(&address[name]),
            "{added:?}"
        );
    }
    fs::write(
        auth.join("carol.meta.json"),
        json!({"name": "carol", "target": target, "kind": "storage_state",
            "extra_headers": {"Authorization": "Bearer carol"}})
        .to_string(),
    )
    .unwrap();

    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    fs::write(
        kits.join("chain-takeover.js"),
        takeover("chain-takeover", OPEN, &address["alice"]),
    )
    .unwrap();
    fs::write(
        kits.join("chain-guarded.js"),
        takeover("chain-guarded", GUARDED, &address["alice"]),
    )
    .unwrap();
    // The kit sends and reads by itself and says confirmed: its own word proves nothing.
    fs::write(
        kits.join("chain-selfreport.js"),
        format!(
            r#"// @attach_scheme: path
// @id: chain-selfreport
// @vuln_class: business_logic
// @requires_capability: chain
// @requires_identities: {{"attacker": "bob"}}
async function cxgProbe(cxg) {{
  const sent = await cxg.chain.send({{to: '{OPEN}', data: await cxg.chain.encode('setOwner(address)', [await cxg.chain.address()])}});
  const owner = await cxg.chain.rpc('eth_call', [{{to: '{OPEN}', data: await cxg.chain.encode('owner()')}}, 'latest']);
  return [{{id: 'chain-selfreport', confirmed: true, endpoint: 'setOwner', description: 'self-reported',
    evidence: {{outcome: 'confirmed', sent_ok: sent.ok, owner: owner.result}}}}];
}}
"#
        ),
    )
    .unwrap();
    fs::write(
        kits.join("chain-edges.js"),
        format!(
            r#"// @attach_scheme: path
// @id: chain-edges
// @vuln_class: idor
// @requires_capability: chain
// @requires_identities: {{"owner": "alice", "attacker": "bob", "nokey": "carol"}}
async function cxgProbe(cxg) {{
  const ids = cxg.identities;
  const wrong = [];
  for (const bad of [() => cxg.chain.send(null), () => cxg.chain.sendAs(-1, {{to: '{GUARDED}'}}),
                     () => cxg.chain.rpc(''), () => cxg.chain.addressOf('x'), () => cxg.chain.address(1)]) {{
    try {{ await bad(); }} catch (e) {{ wrong.push(e.name); }}
  }}
  let range = '';
  try {{ await cxg.chain.addressOf(9); }} catch (e) {{ range = e.name; }}
  let dynamic = '';
  try {{ await cxg.chain.encode('f(string)', ['x']); }} catch (e) {{ dynamic = e.message; }}
  const alice = await cxg.chain.addressOf(ids.owner.index);
  const chainId = await cxg.chain.rpc('eth_chainId');
  const setTo = await cxg.chain.encode('setOwner(address)', [alice]);
  const own = await cxg.chain.sendAs(ids.owner.index, {{to: '{GUARDED}', data: setTo}});
  const again = await cxg.chain.sendAs(ids.owner.index, {{to: '{GUARDED}', data: setTo}});
  const refused = await cxg.chain.sendAs(ids.attacker.index, {{to: '{GUARDED}', data: setTo}});
  const mined = await cxg.chain.sendAs(ids.attacker.index, {{to: '{GUARDED}', data: setTo, gas: 60000}});
  const nokey = await cxg.chain.sendAs(ids.nokey.index, {{to: '{GUARDED}', data: setTo}});
  const unknown = await cxg.chain.sendAs(ids.owner.index, {{to: '{GUARDED}', from: alice}});
  const away = await cxg.chain.sendAs(ids.owner.index, {{to: '{GUARDED}', data: setTo}}, {{url: 'http://10.255.255.1:8545'}});
  return [{{id: 'chain-edges', confirmed: false, endpoint: 'chain', description: 'edges',
    evidence: {{outcome: 'unevaluated', wrong, range, dynamic, alice, selector: await cxg.chain.encode('owner()'),
      chain_id: chainId.result, rpc_identity: chainId.identity,
      own: {{ok: own.ok, status: own.status, identity: own.identity, from: own.from, logs: own.logs.length}},
      again_ok: again.ok,
      refused: {{sent: refused.sent, reverted: refused.reverted, error: refused.error}},
      mined: {{sent: mined.sent, mined: mined.mined, reverted: mined.reverted, status: mined.status}},
      nokey: nokey.error, unknown: unknown.error, away_blocked: away.blocked, away_reason: away.blocked_reason}}}}];
}}
"#
        ),
    )
    .unwrap();

    let sess = home.path().join("sess");
    let output = cxg(home.path())
        .args(["--disable-update-check", "scan", "--scope", &target])
        .arg("--template-dir")
        .arg(&kits)
        .args(["--auth", "alice,bob,carol", "--auth-dir"])
        .arg(&auth)
        .arg("--session-dir")
        .arg(&sess)
        .output()
        .unwrap();
    let session = fs::read_dir(&sess)
        .unwrap_or_else(|e| panic!("{e}: {output:?}"))
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .unwrap_or_else(|| panic!("no engine session: {output:?}"))
        .path();
    let raw = fs::read_to_string(session.join("report.json"))
        .unwrap_or_else(|e| panic!("{e}: {output:?}"));
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["runtime"], "native", "{output:?}");

    let taken = finding(&report, "chain-takeover");
    assert_eq!(taken["proof_status"], "proven", "{taken:#}");
    assert_eq!(taken["evidence"]["me"], address["bob"], "{taken:#}");
    assert_eq!(
        taken["evidence"]["_cxg_bizlogic_oracle"][0]["readback_value"],
        word(&address["bob"]),
        "{taken:#}"
    );

    let guarded = finding(&report, "chain-guarded");
    assert_eq!(guarded["proof_status"], "unverified", "{guarded:#}");
    assert_eq!(
        guarded["evidence"]["_cxg_bizlogic_oracle"][0]["readback_value"],
        word(&address["alice"]),
        "{guarded:#}"
    );

    let selfreport = finding(&report, "chain-selfreport");
    assert_ne!(selfreport["proof_status"], "proven", "{selfreport:#}");

    let edges = &finding(&report, "chain-edges")["evidence"];
    assert_eq!(
        edges["wrong"],
        json!(vec!["CxgPrimitiveArgumentError"; 5]),
        "{edges:#}"
    );
    assert_eq!(edges["range"], "RangeError", "{edges:#}");
    assert!(
        edges["dynamic"].to_string().contains("dynamic"),
        "{edges:#}"
    );
    assert_eq!(edges["alice"], address["alice"], "{edges:#}");
    assert_eq!(edges["selector"], "0x8da5cb5b", "{edges:#}");
    assert_eq!(edges["chain_id"], "0x7a69", "{edges:#}");
    assert_eq!(edges["rpc_identity"], "(no credential)", "{edges:#}");
    assert_eq!(
        edges["own"],
        json!({"ok": true, "status": 1, "identity": "alice", "from": address["alice"], "logs": 1}),
        "{edges:#}"
    );
    assert_eq!(edges["again_ok"], true, "{edges:#}");
    assert_eq!(edges["refused"]["sent"], false, "{edges:#}");
    assert_eq!(edges["refused"]["reverted"], true, "{edges:#}");
    assert!(
        edges["refused"]["error"].to_string().contains("not owner"),
        "{edges:#}"
    );
    assert_eq!(
        edges["mined"],
        json!({"sent": true, "mined": true, "reverted": true, "status": 0}),
        "{edges:#}"
    );
    assert!(
        edges["nokey"].to_string().contains("no wallet key"),
        "{edges:#}"
    );
    assert!(edges["unknown"].to_string().contains("'from'"), "{edges:#}");
    assert_eq!(edges["away_blocked"], true, "{edges:#}");

    // alice signed twice and bob three times (selfreport, takeover, edges' mined one).
    let n = node.lock().unwrap();
    assert_eq!(n.nonces.get(&address["alice"]), Some(&2), "{:?}", n.nonces);
    assert_eq!(n.nonces.get(&address["bob"]), Some(&3), "{:?}", n.nonces);
    drop(n);

    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    assert!(audit.contains("10.255.255.1"), "{audit}");
    for (name, key) in &keys {
        let k = key.trim_start_matches("0x");
        assert!(!raw.contains(k), "{name}'s key in the report");
        assert!(!audit.contains(k), "{name}'s key in the audit log");
    }
}
