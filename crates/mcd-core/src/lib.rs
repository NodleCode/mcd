//! Derivations and codecs for mutual contact discovery.
//!
//! This crate is the normative implementation: the known-answer corpus in
//! `harness/vectors/` is generated from it, and the Kotlin and Swift clients are
//! gated on that corpus. `l1` implements `docs/03-l1-artifact-formats.md`, `device` its section 8,
//! and `l2` implements `docs/02-wire-formats.md`.

pub mod device;
pub mod l1;
pub mod l2;

/// The crate version, which the binaries report so a build can be traced to its
/// format implementation.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_is_the_workspace_version() {
        assert_eq!(version(), "0.1.0");
    }
}
