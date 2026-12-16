# Mutual Contact Discovery (MCD)

**Status: phase 1 is implemented and live in production**: the L1 directory and builder from this repo, the rendezvous `v1` in whisper-connect, and Privacy
Pass issuance in trust-relay. The design is under [`docs/`](docs/), the Rust workspace in
`crates/mcd-core`, `builder/` and `directory/`, the Kotlin and Swift client libraries in
[`clients/`](clients/), and the test harnesses in [`harness/`](harness/). See
[`AGENTS.md`](AGENTS.md) to build it.

Private mutual contact discovery for Nodle services: find which of your contacts
are registered — and connect with them — without the service ever seeing your
address book, and without publishing anything an outsider can mine for registered
users.

The design combines two lines of peer-reviewed work:

- an **OPRF-encoded directory** (unbalanced PSI — Kales et al. USENIX Sec '19,
  Hetz et al. ESORICS '23) for the one-sided "who's already here" bootstrap, and
- an **envelope rendezvous over client-generated keys** (mutuality semantics of
  Hoepman '22, static-static ECDH) so that an actual connection is only ever revealed
  when *both* sides acted toward each other — and so that **no server holds a secret
  that could reveal which pair an entry belongs to**, because the keys are generated
  on device and distributed through the directory.

### "Privacy is necessary for an open society in the electronic age."
Eric Hughes, "A Cypherpunk's Manifesto" (March 9, 1993)

Hughes argued that privacy is not secrecy: it is the power to choose
what you reveal about yourself, and to whom. He held that no government
or corporation will grant that power, so it has to be built and defended
with cryptography, by people who write and publish code.

MCD follows that principle: the service never sees your address book,
your keys are generated on your own device, and a connection is revealed
only when both people have acted toward each other.

## Read this first

[`docs/lite-paper/`](docs/lite-paper/) — the lite paper: the whole design in plain language, with
figures, for anyone who wants the idea before the specification.

[`docs/guide/`](docs/guide/README.md) — a plain-language walkthrough for software
engineers: what we are building, how the pieces talk, and which privacy claims are
honest at launch. Start here. The architecture doc below stays the source of truth —
where the two disagree, it wins.

[`docs/00-architecture.md`](docs/00-architecture.md) — the main design/architecture
document: threat model, both layers, the two-server trust story, scale plan, key
management, abuse controls, and open questions.

[`docs/01-implementation-stack.md`](docs/01-implementation-stack.md) — language and
library decisions, what we implement ourselves versus depend on, and the prototype
that validated the architecture's numbers. The byte layouts are in
[`docs/02-wire-formats.md`](docs/02-wire-formats.md) (L2) and
[`docs/03-l1-artifact-formats.md`](docs/03-l1-artifact-formats.md) (L1), the deployment
contract in [`docs/04-deployment.md`](docs/04-deployment.md).

[`docs/integration/`](docs/integration/README.md) — for app developers: the client facade's API
design, the integration guide and the release process.

[`docs/references/`](docs/references/) — self-contained notes on the sources the
design rests on (Hetz et al., Hoepman, RFC 9497 + the `voprf` Rust crate, and the
cuckoo filter we implement ourselves), written from the primary sources so that
working on this repo never requires fetching a paper from the internet.

## Contributing, security and licence

See [`CONTRIBUTING.md`](CONTRIBUTING.md): changes to `docs/` come one concern per pull request,
and frozen formats change only through the KAT gate. Report vulnerabilities privately, as
[`SECURITY.md`](SECURITY.md) describes, never in a public issue.

Licensed under the [Apache License, Version 2.0](LICENSE). See [`NOTICE`](NOTICE).

## Related

- whisper-connect — sibling
  project: privacy-first discovery of people you *crossed paths with* (BLE
  encounters). This service covers people *already in your address book*; both
  share the mutual-by-construction, network-blind consent principles, and the
  rendezvous: MCD's L2 runs on whisper-connect's rendezvous `v1`.
