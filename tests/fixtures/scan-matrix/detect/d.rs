// @id: d-rust
// @name: d rust
// @severity: high
use std::io::{Read, Write};
fn main() {
    let addr = format!("{}:{}", std::env::var("CERT_X_GEN_TARGET_HOST").unwrap(), std::env::var("CERT_X_GEN_TARGET_PORT").unwrap());
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /debug HTTP/1.0\r\n\r\n").unwrap();
    let mut b = String::new();
    s.read_to_string(&mut b).unwrap();
    println!("{}", if b.contains("CXG-MARKER") { r#"[{"title":"debug page","severity":"high","description":"marker"}]"# } else { "[]" });
}
