# Security

MCD is a privacy system: a flaw that links a person to their contacts, or reveals who is
registered, is a security vulnerability even when nothing crashes.

## Reporting a vulnerability

Report it privately through GitHub's **Report a vulnerability** button on this repository's
Security tab. Do not open a public issue, pull request or discussion for it.

Include what you found, the commit or release it affects, and how to reproduce it. We acknowledge
reports within five working days and keep you informed until a fix ships.

## In scope

- `crates/mcd-core`, the builder, the directory, and the Kotlin and Swift client libraries.
- The frozen formats in `docs/` and the known-answer corpus in `harness/vectors/`, where the
  specification itself allows an attack.
- Anything that breaks a rule in [`AGENTS.md`](AGENTS.md) "Never log".

The rendezvous and Privacy Pass issuance run in sibling services. Report issues you find in their
behaviour here too, and we will route them.
