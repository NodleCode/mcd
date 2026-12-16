//! `mcd-sim`: runs a simulation and prints its report. Logic lives in `mcd_sim::cli`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match mcd_sim::cli::run(&args) {
        Ok((report, clean)) => {
            println!("{report}");
            if clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("mcd-sim: {e}");
            ExitCode::FAILURE
        }
    }
}
