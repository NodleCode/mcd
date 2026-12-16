//! `mcd-builder`: turns the user table into the L1 directory artifacts and the signed manifest.
//! Logic lives in the library (`mcd_builder::cli`), so this stays thin.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Deployed mode: configuration from the environment, input from Postgres, output to GCS.
    if args.first().map(String::as_str) == Some("publish") {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("mcd-builder: runtime: {e}");
                return ExitCode::FAILURE;
            }
        };
        return match rt.block_on(mcd_builder::publish::run_from_env(|k| {
            std::env::var(k).ok()
        })) {
            Ok(summary) => {
                println!("mcd-builder {} publish: {summary}", mcd_core::version());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("mcd-builder publish: {e}");
                ExitCode::FAILURE
            }
        };
    }
    match mcd_builder::cli::run(&args, &mut rand_core::OsRng) {
        Ok(summary) => {
            println!("mcd-builder {}: {summary}", mcd_core::version());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mcd-builder: {e}");
            ExitCode::FAILURE
        }
    }
}
