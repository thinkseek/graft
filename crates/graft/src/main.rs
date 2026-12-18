#![forbid(unsafe_code)]

//! `graft` — AI-native Git-compatible code platform CLI (Rust cutover).
//!
//! Pure-stdlib HTTP/1.1 client against `graftd`; no new dependencies beyond
//! `graft-core`, `serde` and `serde_json`.

mod args;
mod commands;
mod httpclient;
mod render;

#[cfg(test)]
mod test_support;

use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let environment = args::Env::from_process();

    let command = match args::parse(&argv, environment) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!();
            eprint!("{}", args::usage());
            return ExitCode::from(2);
        }
    };

    if matches!(command, args::Command::Help) {
        print!("{}", args::usage());
        return ExitCode::SUCCESS;
    }

    let global = command
        .global()
        .expect("every non-help command carries global options");
    let api = match commands::Api::new(global) {
        Ok(api) => api,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    match api.execute(&command) {
        Ok(outcome) => {
            print!("{}", outcome.text);
            if outcome.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}
