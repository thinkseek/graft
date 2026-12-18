//! Thin development/verification executable for the `graft-dp` library.
//!
//! The production daemon lives in the `graftd` crate; this example exposes the
//! same library entry points so the upstream Git `t/lib-httpd.sh` conformance
//! harness and hook end-to-end tests can drive the engine without a separate
//! binary target in the library crate.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("hook") => graft_dp::hooks::run_hook(&args),
        _ => graft_dp::httpdcompat::run_cli(&args),
    };
    std::process::exit(code);
}
