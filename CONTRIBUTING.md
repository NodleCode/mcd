# Contributing

Read [`AGENTS.md`](AGENTS.md) first: it holds the build, the layout and the rules, for people and
for coding agents alike.

## How changes land

- One concern per pull request. A change to the design goes to `docs/` first, and is reviewed
  before the code or vectors for it exist.
- Never change a frozen value in place. The known-answer corpus in
  [`harness/vectors/`](harness/vectors/README.md) is the gate.
- `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings` and
  `cargo fmt --all --check` pass, and CI's coverage floors hold.
- Security problems go through [`SECURITY.md`](SECURITY.md), not a pull request.

## Developer Certificate of Origin

Every commit carries a `Signed-off-by:` line (`git commit -s`), which certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or
have the right to submit it under this project's licence.

## Licence

Contributions are licensed under the [Apache License, Version 2.0](LICENSE), as its section 5
provides.
