//! `mcd-sim`: a protocol-level end-to-end simulation of N synthetic users.
//!
//! L1 runs in process: `mcd-builder` builds the directory and each client resolves its book through
//! `mcd_core::l1`, within its tier's daily quota. L2 runs against [`rendezvous::Rendezvous`], an
//! in-memory model of the frozen `v1` wire (architecture section 5.2), with every derivation,
//! payload and envelope from `mcd_core::l2`. The sim implements no cryptography of its own.

pub mod cli;
pub mod population;
pub mod rendezvous;
pub mod report;
pub mod sim;

pub use report::Report;
pub use sim::{Config, Faults, LeaveRule, SimError, run};
