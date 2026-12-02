// @scope.file tauri_ext.nse_openpgp.examples.identity_oracle
// @hash sha256:1df9aad9177ef235
// CLI oracle binary that reads a v1 JSON identity corpus from stdin, runs identity::evaluate on every case, and writes the results to stdout.
// Enables cross-language parity checks between the Rust NSE identity reducer and the TypeScript/Swift implementations.
use fluux_nse_openpgp::identity::{evaluate, Corpus};
use std::io::{self, Read};
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let corpus: Corpus = serde_json::from_str(&input).unwrap();
    assert_eq!(corpus.version, 1);
    println!(
        "{}",
        serde_json::to_string(&corpus.cases.iter().map(evaluate).collect::<Vec<_>>()).unwrap()
    );
}
