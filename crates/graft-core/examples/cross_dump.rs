//! Emits a deterministic Ed25519 vector for the Go cross-verifier.
//! Run: `cargo run -p graft-core --example cross_dump --offline`
//! Prints JSON `{pub_hex, message, sig_hex}` on stdout.

use graft_core::federation::KeyPair;

fn main() {
    // 32-byte seed: 0x42 repeated.
    let seed = [0x42u8; 32];
    let kp = KeyPair::from_seed(seed).expect("valid seed");
    let message = b"graft:cross:rust-to-go:v1|rust-ring-signature";
    let sig = kp.sign_hex(message);
    println!(
        "{}",
        serde_json::json!({
            "pub_hex": kp.pub_key_hex(),
            "message": String::from_utf8_lossy(message),
            "sig_hex": sig,
        })
    );
}
