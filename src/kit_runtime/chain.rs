//! `cxg.chain`: an EVM chain reached over its JSON-RPC, with each identity's own wallet.
//!
//! An identity on a chain is its private key. cxg holds it and signs the identity's
//! transactions itself (EIP-155, so a signature for one chain cannot be replayed on another),
//! so a kit names the identity and never sees the key. A transaction cxg signed belongs to
//! that identity; a read over JSON-RPC carries no credential at all, so it belongs to none.

use k256::ecdsa::SigningKey;
use serde_json::Value;
use sha3::{Digest, Keccak256};

/// How long cxg waits for a sent transaction's receipt when the kit names no timeout.
pub const DEFAULT_RECEIPT_TIMEOUT_MS: u64 = 30_000;

/// Keccak-256, the hash Ethereum uses everywhere.
pub fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

/// A wallet: one secp256k1 private key and the address it signs as.
#[derive(Clone)]
pub struct Wallet {
    key: SigningKey,
    address: [u8; 20],
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("address", &self.address_hex())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Wallet {
    /// A wallet from a hex private key (`0x` optional, 32 bytes).
    pub fn from_hex(key: &str) -> Result<Self, String> {
        let raw = key.trim();
        let raw = raw.strip_prefix("0x").unwrap_or(raw);
        let bytes = hex::decode(raw)
            .map_err(|_| "the wallet key is not hex (expected 64 hex digits)".to_string())?;
        if bytes.len() != 32 {
            return Err(format!(
                "the wallet key is {} bytes; a secp256k1 private key is 32",
                bytes.len()
            ));
        }
        let key = SigningKey::from_slice(&bytes)
            .map_err(|_| "the wallet key is not a valid secp256k1 private key".to_string())?;
        let point = key.verifying_key().to_encoded_point(false);
        let hash = keccak(&point.as_bytes()[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..]);
        Ok(Self { key, address })
    }

    /// The address, lower-case `0x` hex.
    pub fn address_hex(&self) -> String {
        format!("0x{}", hex::encode(self.address))
    }

    /// Sign a legacy transaction for `chain_id` and return the raw bytes to send.
    pub fn sign(&self, tx: &Transaction, chain_id: u64) -> Result<Vec<u8>, String> {
        let mut fields = tx.fields();
        fields.push(rlp_uint(&be_trimmed(&chain_id.to_be_bytes())));
        fields.push(rlp_uint(&[]));
        fields.push(rlp_uint(&[]));
        let hash = keccak(&rlp_list(&fields));
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&hash)
            .map_err(|e| format!("signing failed: {e}"))?;
        let v = u128::from(recovery.to_byte()) + u128::from(chain_id) * 2 + 35;
        let bytes = signature.to_bytes();
        let mut fields = tx.fields();
        fields.push(rlp_uint(&be_trimmed(&v.to_be_bytes())));
        fields.push(rlp_uint(&be_trimmed(&bytes[..32])));
        fields.push(rlp_uint(&be_trimmed(&bytes[32..])));
        Ok(rlp_list(&fields))
    }
}

/// A legacy transaction, every quantity big-endian with no leading zeros.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Transaction {
    /// The sender's next nonce
    pub nonce: Vec<u8>,
    /// The gas price, in wei
    pub gas_price: Vec<u8>,
    /// The gas limit
    pub gas: Vec<u8>,
    /// The recipient; `None` creates a contract.
    pub to: Option<[u8; 20]>,
    /// The value sent, in wei
    pub value: Vec<u8>,
    /// The call data
    pub data: Vec<u8>,
}

impl Transaction {
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(&self.nonce),
            rlp_uint(&self.gas_price),
            rlp_uint(&self.gas),
            rlp_bytes(self.to.as_ref().map(|a| a.as_slice()).unwrap_or(&[])),
            rlp_uint(&self.value),
            rlp_bytes(&self.data),
        ]
    }
}

/// What a kit asked to send: `{to, data, value, gas}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// The recipient; `None` deploys `data`.
    pub to: Option<[u8; 20]>,
    /// The call data
    pub data: Vec<u8>,
    /// The value sent, in wei
    pub value: Vec<u8>,
    /// The gas limit, when the kit named one; otherwise cxg asks the node to estimate it.
    pub gas: Option<Vec<u8>>,
}

/// Read a kit's transaction strictly: an unknown key is a mistake worth naming.
pub fn spec(args: &Value) -> Result<Spec, String> {
    let Some(obj) = args.as_object() else {
        return Err("the transaction must be an object {to, data, value, gas}".into());
    };
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "to" | "data" | "value" | "gas"))
    {
        return Err(format!(
            "unknown transaction field '{k}' (expected to, data, value or gas)"
        ));
    }
    let to = match obj.get("to") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(address(s)?),
        Some(_) => return Err("to must be a 0x address".into()),
    };
    let data = match obj.get("data") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => hex_bytes(s).map_err(|e| format!("data: {e}"))?,
        Some(_) => return Err("data must be 0x hex".into()),
    };
    if to.is_none() && data.is_empty() {
        return Err("a transaction needs a to address, or data to deploy".into());
    }
    let value = match obj.get("value") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => quantity(v).map_err(|e| format!("value: {e}"))?,
    };
    let gas = match obj.get("gas") {
        None | Some(Value::Null) => None,
        Some(v) => Some(quantity(v).map_err(|e| format!("gas: {e}"))?),
    };
    Ok(Spec {
        to,
        data,
        value,
        gas,
    })
}

/// A 20-byte address from `0x` hex.
pub fn address(s: &str) -> Result<[u8; 20], String> {
    let bytes = hex_bytes(s).map_err(|e| format!("address {s:?}: {e}"))?;
    <[u8; 20]>::try_from(bytes.as_slice()).map_err(|_| format!("address {s:?} is not 20 bytes"))
}

/// Bytes from `0x` hex (an odd digit count is a mistake, not a nibble to pad).
pub fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or("expected 0x hex")?;
    hex::decode(raw).map_err(|_| "not valid hex".into())
}

/// A quantity: a non-negative integer, a decimal string, or a `0x` hex string, up to 256
/// bits. Returned big-endian with no leading zeros.
pub fn quantity(v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .map(|n| be_trimmed(&n.to_be_bytes()))
            .ok_or_else(|| format!("{n} is not a non-negative integer (pass a string above 2^53)")),
        Value::String(s) => {
            let s = s.trim();
            if let Some(h) = s.strip_prefix("0x") {
                let padded = if h.len() % 2 == 1 {
                    format!("0{h}")
                } else {
                    h.to_string()
                };
                let bytes = hex::decode(padded).map_err(|_| format!("{s:?} is not hex"))?;
                let trimmed = be_trimmed(&bytes);
                if trimmed.len() > 32 {
                    return Err(format!("{s:?} is wider than 256 bits"));
                }
                Ok(trimmed)
            } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                decimal(s)
            } else {
                Err(format!("{s:?} is not a decimal or 0x hex quantity"))
            }
        }
        _ => Err("expected a number or a string".into()),
    }
}

/// A decimal string to big-endian bytes, without a big-integer library.
fn decimal(s: &str) -> Result<Vec<u8>, String> {
    let mut out = [0u8; 32];
    for digit in s.bytes().map(|b| u32::from(b - b'0')) {
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let next = u32::from(*byte) * 10 + carry;
            *byte = next as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return Err(format!("{s:?} is wider than 256 bits"));
        }
    }
    Ok(be_trimmed(&out))
}

/// A quantity from a JSON-RPC answer (`"0x1a"`).
pub fn rpc_quantity(v: &Value) -> Option<Vec<u8>> {
    v.as_str()
        .filter(|s| s.starts_with("0x"))
        .and_then(|s| quantity(&Value::String(s.to_string())).ok())
}

/// A small quantity from a JSON-RPC answer, as a number.
pub fn rpc_u64(v: &Value) -> Option<u64> {
    let bytes = rpc_quantity(v)?;
    (bytes.len() <= 8).then(|| bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
}

/// `0x`-prefixed minimal hex of a quantity, as JSON-RPC writes one.
pub fn quantity_hex(bytes: &[u8]) -> String {
    let h = hex::encode(be_trimmed(bytes));
    let h = h.trim_start_matches('0');
    format!("0x{}", if h.is_empty() { "0" } else { h })
}

fn be_trimmed(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn rlp_uint(be: &[u8]) -> Vec<u8> {
    rlp_bytes(&be_trimmed(be))
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut out = rlp_length(bytes.len(), 0x80);
    out.extend_from_slice(bytes);
    out
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut out = rlp_length(body.len(), 0xc0);
    out.extend(body);
    out
}

fn rlp_length(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let be = be_trimmed(&(len as u64).to_be_bytes());
        let mut out = vec![offset + 55 + be.len() as u8];
        out.extend(be);
        out
    }
}

/// A function selector: the first four bytes of the signature's hash. Exposed so a kit in
/// another language gets the same answer as one in JavaScript.
pub fn selector(signature: &str) -> String {
    let compact: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
    format!("0x{}", hex::encode(&keccak(compact.as_bytes())[..4]))
}

/// ABI-encode static arguments (`address`, `bool`, `uintN`, `bytesN`), one 32-byte word
/// each. A dynamic type (`string`, `bytes`, an array) is refused by name: build that call
/// data in the kit and pass it as `data`.
pub fn abi_words(types: &[String], values: &[Value]) -> Result<Vec<u8>, String> {
    if types.len() != values.len() {
        return Err(format!("{} types but {} values", types.len(), values.len()));
    }
    let mut out = Vec::with_capacity(32 * types.len());
    for (ty, value) in types.iter().zip(values) {
        let ty = ty.trim();
        let mut word = [0u8; 32];
        if ty == "address" {
            let a = address(value.as_str().ok_or("an address must be a 0x string")?)?;
            word[12..].copy_from_slice(&a);
        } else if ty == "bool" {
            word[31] = u8::from(value.as_bool().ok_or("a bool must be true or false")?);
        } else if let Some(bits) = ty.strip_prefix("uint") {
            let bits: usize = if bits.is_empty() {
                256
            } else {
                bits.parse().map_err(|_| format!("unknown type {ty:?}"))?
            };
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                return Err(format!("unknown type {ty:?}"));
            }
            let q = quantity(value).map_err(|e| format!("{ty}: {e}"))?;
            if q.len() * 8 > bits {
                return Err(format!("{ty}: the value does not fit"));
            }
            word[32 - q.len()..].copy_from_slice(&q);
        } else if let Some(n) = ty.strip_prefix("bytes").filter(|n| !n.is_empty()) {
            let n: usize = n.parse().map_err(|_| format!("unknown type {ty:?}"))?;
            if n == 0 || n > 32 {
                return Err(format!("unknown type {ty:?}"));
            }
            let b = hex_bytes(value.as_str().ok_or("bytesN must be a 0x string")?)?;
            if b.len() != n {
                return Err(format!("{ty} needs {n} bytes, got {}", b.len()));
            }
            word[..n].copy_from_slice(&b);
        } else if matches!(ty, "string" | "bytes") || ty.ends_with(']') {
            return Err(format!(
                "{ty} is a dynamic type; build this call data in the kit and pass it as data"
            ));
        } else {
            return Err(format!("unknown type {ty:?}"));
        }
        out.extend_from_slice(&word);
    }
    Ok(out)
}

/// The argument types of a function signature such as `setOwner(address,uint256)`.
pub fn signature_types(signature: &str) -> Result<Vec<String>, String> {
    let compact: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
    let open = compact
        .find('(')
        .ok_or("a signature looks like name(type,...)")?;
    let inner = compact[open + 1..]
        .strip_suffix(')')
        .ok_or("a signature looks like name(type,...)")?;
    if open == 0 {
        return Err("a signature needs a function name".into());
    }
    Ok(if inner.is_empty() {
        Vec::new()
    } else {
        inner.split(',').map(str::to_string).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The worked example in EIP-155 itself: the same key, transaction and chain must give
    /// the same signed bytes, or a real node recovers a different sender.
    #[test]
    fn the_eip155_example_signs_to_its_published_bytes() {
        let wallet =
            Wallet::from_hex("0x4646464646464646464646464646464646464646464646464646464646464646")
                .unwrap();
        let tx = Transaction {
            nonce: vec![9],
            gas_price: quantity(&json!("20000000000")).unwrap(),
            gas: quantity(&json!(21000)).unwrap(),
            to: Some(address("0x3535353535353535353535353535353535353535").unwrap()),
            value: quantity(&json!("1000000000000000000")).unwrap(),
            data: vec![],
        };
        assert_eq!(
            hex::encode(wallet.sign(&tx, 1).unwrap()),
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(
            wallet.address_hex(),
            "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
        );
    }

    #[test]
    fn a_wallet_key_is_checked_and_never_printed() {
        assert!(Wallet::from_hex("0x12").is_err());
        assert!(Wallet::from_hex("zz").is_err());
        assert!(Wallet::from_hex(&"00".repeat(32)).is_err());
        let w = Wallet::from_hex(&"11".repeat(32)).unwrap();
        assert!(!format!("{w:?}").contains("1111"));
    }

    #[test]
    fn quantities_read_decimal_hex_and_numbers() {
        assert_eq!(quantity(&json!(0)).unwrap(), Vec::<u8>::new());
        assert_eq!(quantity(&json!("0x0100")).unwrap(), vec![1, 0]);
        assert_eq!(quantity(&json!("256")).unwrap(), vec![1, 0]);
        assert_eq!(quantity(&json!("0x1")).unwrap(), vec![1]);
        assert!(quantity(&json!(-1)).is_err());
        assert!(quantity(&json!("1e3")).is_err());
        assert!(quantity(&json!(format!("0x1{}", "0".repeat(64)))).is_err());
        assert_eq!(quantity_hex(&[0, 0x1a]), "0x1a");
        assert_eq!(quantity_hex(&[]), "0x0");
        assert_eq!(rpc_u64(&json!("0x539")), Some(1337));
    }

    #[test]
    fn a_transaction_is_read_strictly() {
        let to = "0x3535353535353535353535353535353535353535";
        assert!(spec(&json!({"to": to})).is_ok());
        assert!(spec(&json!({"to": to, "from": to})).is_err());
        assert!(spec(&json!({"to": "0x12"})).is_err());
        assert!(spec(&json!({"data": "0x"})).is_err());
        assert!(spec(&json!({"to": to, "data": "0xabc"})).is_err());
        assert_eq!(selector("transfer(address, uint256)"), "0xa9059cbb");
    }

    #[test]
    fn static_arguments_encode_to_words() {
        let types = signature_types("transfer(address,uint256)").unwrap();
        let words = abi_words(
            &types,
            &[
                json!("0x3535353535353535353535353535353535353535"),
                json!(1),
            ],
        )
        .unwrap();
        assert_eq!(
            hex::encode(words),
            format!(
                "{}{}{}{}",
                "0".repeat(24),
                "35".repeat(20),
                "0".repeat(63),
                "1"
            )
        );
        assert!(abi_words(&["string".into()], &[json!("x")])
            .unwrap_err()
            .contains("dynamic"));
        assert!(abi_words(&["uint8".into()], &[json!(256)]).is_err());
        assert!(signature_types("(address)").is_err());
        assert_eq!(signature_types("owner()").unwrap(), Vec::<String>::new());
    }
}
