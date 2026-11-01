//! Test helper for `client/tests/Invoke-WrapClientParity.ps1` (PROTOCOL.md 20.2 test 64): prints
//! the ledger entries (10.2) of the given request ids as one JSON object
//! `{"<id>": {"op", "arg_digest", "state"} | null}`, so that the argument digests of the same call
//! made by the WrapClient module and by `wrap-client` can be compared.
//!
//! Usage: `ledger-digest <ledger-dir> <principal> <id>...`. The directory must be a COPY of a
//! stopped host's `<data_dir>\ledger` (opening the ledger writes its schema marker).

use std::str::FromStr;

use serde_json::{json, Map, Value};
use wrap_proto::ids::RequestId;
use wrap_proto::uri::WrapUri;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: ledger-digest <ledger-dir-copy> <principal> <id>...");
        std::process::exit(2);
    }
    let ledger = match wrapd::ledger::Ledger::open(std::path::Path::new(&args[1])) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ledger-digest: cannot open {}: {e}", args[1]);
            std::process::exit(1);
        }
    };
    let Ok(principal) = WrapUri::from_str(&args[2]) else {
        eprintln!("ledger-digest: bad principal {}", args[2]);
        std::process::exit(2);
    };
    let mut out = Map::new();
    for id in &args[3..] {
        let Ok(rid) = RequestId::from_str(id) else {
            eprintln!("ledger-digest: bad request id {id}");
            std::process::exit(2);
        };
        let v = match ledger.get(&principal, rid) {
            Ok(Some(e)) => {
                json!({"op": e.op, "arg_digest": e.arg_digest, "state": format!("{:?}", e.state)})
            }
            Ok(None) => Value::Null,
            Err(e) => {
                eprintln!("ledger-digest: {id}: {e}");
                std::process::exit(1);
            }
        };
        out.insert(id.clone(), v);
    }
    println!("{}", Value::Object(out));
}
