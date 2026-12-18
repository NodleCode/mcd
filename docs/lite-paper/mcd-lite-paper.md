# Private Mutual Contact Discovery

*Nodle · Lite paper*

**Secure connections between people who already know each other, with no social graph ever collected**

Find the people you already know, and connect only when you both want to, without anyone collecting your address book or learning who knows whom.

Version 1.0 · December 2026 · Technical disclosure with a plain-language introduction

> This is the Markdown version of [`mcd-lite-paper.html`](mcd-lite-paper.html), kept for review and search. The HTML and its printed [`mcd-lite-paper.pdf`](mcd-lite-paper.pdf) are the reference layout. The figures are in [`figures/`](figures/).

- [1. The problem with contact discovery](#1-the-problem-with-contact-discovery)
- [2. What we promise](#2-what-we-promise)
- [3. The design in one picture](#3-the-design-in-one-picture)
- [4. Layer 1: the private directory](#4-layer-1-the-private-directory)
- [5. Layer 2: the mutual meeting point](#5-layer-2-the-mutual-meeting-point)
- [6. Confirm, then leave](#6-confirm-then-leave)
- [7. Anonymous permission to write](#7-anonymous-permission-to-write)
- [8. Keeping the directory honest](#8-keeping-the-directory-honest)
- [9. Ready for quantum computers](#9-ready-for-quantum-computers)
- [10. Engineering for forgetfulness](#10-engineering-for-forgetfulness)
- [11. What it does not protect, yet](#11-what-it-does-not-protect-yet)
- [12. Standing on published work](#12-standing-on-published-work)
- [A. Technical specification](#a-technical-specification)
- [B. Glossary](#b-glossary)
- [C. References](#c-references)

## Summary

Most apps find your friends by uploading your address book to a server. That server then holds a map of who knows whom, for every user, forever. Mutual Contact Discovery (MCD) does the same job without that map ever existing anywhere.

MCD has two layers. The **private directory** lets your phone check which of your contacts are registered, using a cryptographic technique in which the server scrambles phone numbers it cannot see. The **mutual meeting point** lets two people connect only when *both* of them have the other in their contacts. Their two phones compute the same secret address on their own, leave sealed envelopes there, and remove them once the introduction is complete. The server that holds the envelopes never learns who wrote them, who they are for, or what they say. Writes to it are paid for with anonymous tokens, so not even an account name reaches it.

The design uses recently standardised building blocks: oblivious pseudorandom functions (RFC 9497, 2023), Privacy Pass anonymous tokens (RFCs 9576 to 9578, 2024), the ML-KEM post-quantum standard (FIPS 203, 2024) and the key transparency work under way at the IETF. It credits the academic work it builds on, and adds a set of mechanisms of its own that are specified in full in Appendix A.

This paper is published as a technical disclosure, so that every mechanism it describes is part of the public state of the art and free for anyone to use.

## 1. The problem with contact discovery

When you install a messaging or social app, it usually asks for your contacts so it can show you who else is there. The common way to do this is simple: the app sends your whole address book to the company's servers, and the servers reply with the matches.

The cost is hidden but large. After a few million users, the company holds a near-complete graph of who knows whom, including people who never installed the app. That graph is valuable to advertisers and attractive to attackers, and it can be demanded by courts and governments. It cannot be un-collected.

### Why "we only store hashes" does not help

A common reassurance is that phone numbers are hashed before upload. But there are only about ten billion possible phone numbers. A laptop can hash all of them in hours and reverse every "anonymised" entry. Researchers have shown this repeatedly against deployed messengers, and in 2025 a single study enumerated about 3.5 billion accounts on one of the largest of them.

### Why "trust our secure hardware" is not enough

The most careful messenger today processes contacts inside a secure enclave on its servers, so that even its own engineers cannot read them. That is a real improvement, but it asks users to trust a specific chip vendor and its attestation process, and enclaves have a history of side-channel breaks. We wanted an answer that relies on mathematics instead of hardware.

### Why discovery should be mutual

Even a perfectly private directory answers a one-sided question: "is this number registered?" Anyone who has your number can ask it. Connecting is different. Two people should be introduced only when *both* already have each other's number, the same way two people who know each other would. A stranger who has your number should get nothing beyond the basic "registered or not" answer, and the service should not even learn that they tried.

## 2. What we promise

- **Your address book stays on your phone.** No contact list, hashed or plain, is ever uploaded. The directory server scrambles numbers it cannot see.

- **No social graph on our servers.** The store that connects two people sees random addresses and sealed envelopes. No server holds a secret that could reveal a pair.

- **Mutual, or nothing.** Your envelope can be read only by someone whose number you have and who has yours. One-sided interest reveals nothing to the other person.

- **No account on the connection path.** Writes to the meeting point are paid for with anonymous tokens, so the request carries no account, phone number or wallet.

- **Nothing left behind.** Once two phones have introduced themselves, they delete their envelopes. A completed connection leaves no record in the store.

- **Ready for the next decade.** Address-book queries stay private even against a future quantum computer, and a post-quantum upgrade path is specified.

### Who learns what

| Party | What it can learn | What it never learns |
|----|----|----|
| **Directory server** | That a verified account asked to scramble a certain number of values today | Which numbers they were, or which of them are registered |
| **Anyone who downloads the directory** | How many users are registered, from the filter. The key table looks like random bytes | Any phone number, or any user's key, without asking the rate-limited server one number at a time |
| **Token issuer** | That a verified phone number collected its weekly batch of tokens | Where, when or whether any token was spent |
| **Meeting-point store** | Random 32-byte addresses, fixed-size sealed envelopes, valid anonymous tokens, whether both sides of an address are filled, and the network address and time of each request | Who wrote an envelope, who it is for, what it says, or which phase of an introduction it belongs to |
| **Someone who has your number** | That you are registered (one lookup, counted against their daily allowance) | Anything else, unless you also have their number |

## 3. The design in one picture

MCD splits the job into two questions, answered by two separate services that never need to talk to each other about users.

![Overview: two phones, a directory, a meeting-point store and a token issuer](figures/figure-1.svg)

**Figure 1.** Each phone asks the directory blindly which contacts are registered and fetches their public keys (①). When two people have each other's number, their phones compute the same secret without talking to anyone, and use it to meet at the store (②). The token issuer hands out anonymous tokens that pay for writes to the store.

| Layer | Question | Main tools | What it reveals |
|----|----|----|----|
| **1 · Private directory** | Which of my contacts are registered, and what are their public keys? | Verifiable oblivious pseudorandom function (RFC 9497), cuckoo filter, encrypted key table, signed manifest | Only "registered or not", one number at a time, to someone who already has the number |
| **2 · Mutual meeting point** | Do we both want to connect? | Diffie-Hellman between users' own keys, a blind two-operation store, sealed fixed-size envelopes, Privacy Pass | Nothing, unless both sides act. Not even then to the store |

The two layers depend on each other on purpose. Layer 1 is how phones find each other's public keys, and Layer 2 uses those keys so that no server ever holds a secret that could unlock a pair.

## 4. Layer 1: the private directory

The directory answers "which of my contacts are registered?" without seeing the contacts. It does this with three pieces: a scrambling function only the server can compute, published files that only scrambled values can read, and a signed index that ties them together.

### 4.1 Scrambling a number you cannot see

The server holds one secret key. Applying that key to a phone number produces a scrambled value that looks random and cannot be reversed. Because only the server holds the key, nobody can build a dictionary of scrambled values offline: every guess has to go through the server, which counts it.

The clever part is that your phone gets numbers scrambled *without showing them to the server*. This is an **oblivious pseudorandom function** (OPRF), standardised as RFC 9497. We use its verifiable mode over the ristretto255 group.

Think of sending a letter in a sealed carbon-paper envelope. The notary stamps the outside without opening it, the stamp goes through the carbon onto the letter inside, and you open the envelope at home. The notary never read the letter, yet your letter now carries their stamp.

![Blind evaluation in four steps](figures/figure-2.svg)

**Figure 2.** Blind evaluation. A whole address book goes in one batch with one short proof. The blinding is perfect in the mathematical sense: a recorded request reveals nothing about the number, even to an attacker with unlimited computing power, including a future quantum computer.

The proof matters. Without it, a dishonest server could use a different key for one targeted user and so mark that user's lookups. With it, the phone checks that the server used the same key that the published directory was built with. That key arrives in a signed index (below) whose signing key is built into the app.

### 4.2 A public directory that only scrambled values can read

Every day the directory publishes two files built from the scrambled values of all registered users. Phones download them and do all matching locally.

- **The membership filter** is a compact cuckoo filter: a short tag for each registered user's scrambled value, in one of two buckets chosen by that value. If your contact's scrambled value has its tag in one of its two buckets, the contact is registered. The chance of a false match is below one in 500 million.
- **The key table** holds each registered user's public key, locked in a small encrypted box. The key to each box is derived from *that user's own scrambled value*, and the box sits in one of two buckets chosen from the same value. There is no label on any box. Your phone tries to open the few boxes in the two buckets, and only the right one opens.

![Looking up a contact in the filter and the key table](figures/figure-3.svg)

**Figure 3.** The scrambled value locates the entries and also unlocks them. Someone who downloads the files but cannot obtain scrambled values from the server sees tags it cannot reverse and random bytes: not which numbers are registered, and not the public keys.

Two details make the key table unusually quiet. First, it stores no tag or fingerprint per entry: position does the addressing and the encryption's own integrity check does the verification. That saves space and leaves nothing to compare. Second, the key table always has exactly as many buckets as the filter, a power of two, so its size reveals nothing the filter does not already reveal. The filter itself does show how many users are registered, because every user adds one tag to it. The dummy insertions on the roadmap (section 11) are what would blur that number.

Both files are split into numbered, content-hashed partitions. Today phones download them whole, which costs a few megabytes. The partitions are sized so that a later move to private information retrieval, in which a phone fetches only the partitions it needs without revealing which, works on the same files.

### 4.3 One signed index, chained day by day

Each daily build publishes a small **manifest**: an epoch number that only goes up, the hash of the previous manifest, the server's public scrambling key, the hashes of every partition, and the address of the service. The manifest is signed, and the app ships with the signing key built in. So the server can rotate its scrambling key, or move, without an app update, and a phone can tell whether it is being shown a history that does not join up with the one it saw yesterday.

### 4.4 Every guess costs something

Because all guessing has to go through the server, the server's daily allowance is the real defence against enumeration. Each scrambled value costs one unit, counted against the caller's verified phone number and shared by up to five devices on that number. The daily allowance depends on how strongly the device can prove it is a genuine, unmodified phone: 5, 10, 100 or 500 units a day. Device attestation raises the allowance but is never required, so people with older or unusual phones are slowed down, never shut out. Phones spend their allowance wisely: their own number first (see section 8), then the contacts most likely to match, then only new contacts afterwards.

## 5. Layer 2: the mutual meeting point

Knowing that Bob is registered is not the same as connecting with him. Layer 2 introduces two people only when each has the other's number, and it does so without any server learning that the two of them exist as a pair.

### 5.1 A secret only the two of you can compute

When a phone first registers, it creates its own key pair. The private half never leaves the phone. The public half is published, locked, in the key table from section 4. When Alice's phone looks up Bob, it gets Bob's public key. When Bob's phone looks up Alice, it gets hers.

Each phone then combines its own private key with the other's public key. This is a Diffie-Hellman exchange, the same mathematics that secures most of the web, and it has a useful property: both sides arrive at **exactly the same secret**, without sending each other anything. No server ever had the ingredients, so no server can compute it.

Imagine each person mixes their own secret paint colour into a shared base and publishes the result. Alice adds her secret colour to Bob's published mix, Bob adds his to Alice's, and both end up with the same final colour, which nobody watching can reproduce.

![From the shared secret to a meeting address and two envelope keys](figures/figure-4.svg)

**Figure 4.** One shared secret becomes three independent values: where to meet, and one sealing key per direction. Mixing in both numbers and both keys means a directory that published a real key under the wrong number would leave the two phones at different addresses, so the trick fails quietly instead of succeeding.

### 5.2 A store with only two operations

The meeting point is a store of sealed envelopes, each filed under a meeting address and a side (0 or 1). It offers exactly two operations.

- **Sync**: "put my envelope on my side of this address, and give me whatever is on the other side." Writing and reading happen in one atomic step. There is *no way to read without writing*, so nobody can look without leaving something behind. A dishonest contact, one whose number you have and who has yours, could still write junk instead of a real envelope, read yours, and leave. Your phone then counts an envelope that failed to open, and each attempt costs them a token: the token allowance limits this kind of probing but does not prevent it. A new envelope always replaces the old one on that side, so a party cannot block a side by squatting on it.
- **Drop**: "remove my envelope from this address." It needs no token and leaves no trace. Knowing the address is the permission, and only the two people in a pair can compute it.

There are no push notifications, because a push would require knowing which device to wake. Phones simply sync when the app opens and once a day in the background, so a match appears within about a day at most.

![Sequence of a mutual match](figures/figure-5.svg)

**Figure 5.** A mutual match. If Bob never had Alice's number, he could not compute the address, and Alice's envelope would sit unread until she stopped re-posting it. Neither Bob nor the store would ever learn that she tried.

### 5.3 What is inside an envelope

Every envelope is exactly 256 bytes, sealed with ChaCha20-Poly1305 under the sender's direction key. The meeting address and side are bound into the seal, so the store cannot move an envelope to another address or swap the two sides. Inside is a fixed-length record:

- a **version** byte and a **day number**, so stale or replayed envelopes can be recognised (5.4);
- a **kind** byte and a few **flags**, including the "I have opened yours" flag of section 6;
- the sender's **view of the directory**, as the epoch and hash of the newest manifest it trusts (section 8);
- the **connection details** the two people will use afterwards, such as an address on a private messaging network;
- **padding** to a constant length, placed *inside* the seal, so every envelope of every kind has the same size.

Everything that could tell the store what stage an introduction has reached is inside the seal. To the store, a first hello, an acknowledgement and a re-post all look like the same 256 random-looking bytes.

### 5.4 Freshness the receiver can check

The store cannot read envelopes, but it could try to replay an old one to fake an introduction. So each envelope carries the day it was written, and the receiving phone ignores any envelope more than 21 days old, more than one day in the future, or older than one it has already accepted from that person. An envelope from the same day is accepted, which is how a same-day acknowledgement gets through.

An envelope that fails to open, or opens but fails these checks, is not an error. The phone shows nothing and quietly increments a counter. Across all users, the rate of these events is a useful signal of misbehaviour, without any single report identifying anyone.

## 6. Confirm, then leave

Once Alice and Bob have each other's connection details, they no longer need the meeting point. Leaving their envelopes there would only create a record for someone to find later. So they delete them. The hard part is deciding *when* it is safe to delete, because of one property of the store: a sync writes before it reads. When you post an acknowledgement, you cannot be sure the other side has read it.

Leave too early and the other person may never see your envelope or your acknowledgement, and may keep re-posting for months. Leave too late and the record lingers. We settled the rule with a simulation of 583 matched pairs, including days with skipped syncs and phones that sync in a different order each day. A simpler, intuitive rule stranded 164 of those pairs. The rule below stranded none.

**The leave rule**

After opening the other side's envelope, a phone sets the **ack** flag ("I have opened yours") in its own envelope from then on. A phone deletes its envelope only when it holds the other side's envelope, has seen the other side's ack, and one of these is true:

1.  **First sighting:** its own ack was already stored before the sync that *first* showed it the other side's ack. The other side therefore wrote its ack after reading ours.
2.  **Other side gone:** it saw the other side's ack on an earlier sync, and now finds the other side empty. The other side acknowledged, so it has our envelope, and it has left.

An empty other side on its own is **never** a reason to leave: the record may simply have expired before the other person read ours.

![Sequence of confirm and leave](figures/figure-6.svg)

**Figure 6.** Confirm and leave. At least one side can always use rule 1, because both sides cannot each have written their acknowledgement after the other. The whole exchange finishes about three daily syncs after the second person's first deposit.

Two refinements keep this robust in the real world. If a response is lost in transit, the phone retries once, about two seconds later (with a little random jitter), so it learns whether its acknowledgement was stored. And an envelope that never gets an answer is re-posted daily for at most 90 days, then retried monthly, so one-sided interest does not sit in the store indefinitely.

The payoff is large. A completed connection costs nothing further and leaves nothing behind. It returns to the store only if one of the two people changes their key, at which point the pair introduces itself again and leaves again.

## 7. Anonymous permission to write

A store anyone can write to will be abused, so writes need a limit. But if each sync carried an account name, the store could link two deposits at one address to two accounts, and the whole design would collapse into a social graph again. MCD resolves this with **Privacy Pass**, the anonymous-token standard published by the IETF in 2024 (RFCs 9576, 9577 and 9578).

![Privacy Pass issuance and redemption](figures/figure-7.svg)

**Figure 7.** Tokens are signed blind at issuance and checked with a public key at redemption, so the two services cannot join their records even if they wanted to.

The way tokens are handed out matters as much as the cryptography. We follow four rules:

1.  **A fixed batch, never a request-shaped one.** Each verified phone number receives a batch of the same size at verification and then once a week, sized for a large address book plus headroom. If the batch depended on how many contacts you claimed, the issuer would learn how many contacts you have.
2.  **Attestation multiplies, never gates.** A device that proves it is genuine gets a somewhat larger batch (up to one and a half times the base). A device that cannot prove it still gets the base batch.
3.  **No top-ups.** A phone that runs out never asks for more, because the request itself would reveal unusual activity. Instead it slows down in a fixed order: it first finishes introductions already in progress, so nothing is left half-done in the store, then spreads its remaining re-posts over the rest of the week.
4.  **Deleting is free.** Drop needs no token. A phone that has run out must still be able to clean up after itself.

This changes the economics of abuse. A bulk enumerator cannot out-write an honest user from a single account. It needs more verified phone numbers, each a real cost. The store keeps each spent token for two weekly key periods plus an hour, the longest a token can be valid, and checks that each token was minted for this specific service.

## 8. Keeping the directory honest

Publishing keys creates one serious risk. A dishonest or compromised directory could publish a fake key for Bob, keep the private half, and impersonate him to Alice. MCD addresses this in layers, each available today, with full key transparency as the next step.

### 8.1 A chain of keys only you can extend

Each phone keeps one random seed and derives from it, for each key generation, two keys: the discovery key used in Layer 2 and a separate signing key. Every new generation is signed by the previous generation's signing key, so only the holder of the old key can introduce a new one. The very first key, and a replacement after a lost phone, need a one-time permission from the phone-verification service. It lasts five minutes, is limited to one replacement per number per day, and commits in advance to both new public keys. The directory checks the permission and then discards it.

![Enrollment chain](figures/figure-8.svg)

**Figure 8.** The enrollment chain. Signatures cover a scrambled label for the number, never the number itself, so the chain can one day be published for anyone to audit without publishing a single phone number.

The label is the number run through a second scrambling key that never changes, kept separate from the daily directory key that may rotate. That lets the label stay the same for life while the directory key rotates freely, and a future public log can be checked without revealing the numbers it covers.

### 8.2 Every phone checks its own entry first

On every new directory version, a phone looks up its *own* number before anything else and checks that the directory publishes its own current key. If the entry is missing, out of date or different, the phone refuses to use that directory version for any lookup or introduction until the problem clears, and a later failed check withdraws approval from earlier versions. A directory that wants to fake someone's key therefore has to show that person a different directory from everyone else.

### 8.3 Contacts compare notes, invisibly

That is what the next check catches. Every sealed envelope carries the epoch and hash of the newest directory index its sender trusts. When two phones meet, each compares the other's view with its own. A directory that showed one person a doctored version has to show them a different index, and their honest contacts will notice the mismatch. The store cannot see the comparison, forge it, or even tell that one is happening. One mismatch is not proof, because any contact can write whatever it likes there, so phones count mismatches and the fleet-wide rate is the signal.

### 8.4 Next: an auditable public log

The manifest already reserves a field for the root of an append-only key transparency log, in the shape being standardised at the IETF. Entries will be filed under the scrambled labels of 8.1, which phones obtain by blind evaluation, so the operator stores and publishes labels only. The planned response to a problem is graded: a mismatch on your own entry warns you, a mismatch on a contact's entry quietly sets that contact aside, and an inconsistent log stops the phone from accepting anything newer.

## 9. Ready for quantum computers

A large quantum computer, if one is built, would break the elliptic-curve mathematics that MCD, like most of the internet, uses today. The practical question is not whether, but *what someone could record now and unlock later*. We answer it honestly, piece by piece.

| Piece | Against a future quantum computer |
|----|----|
| **Your address-book lookups** | **Safe, permanently.** Blinding is information-theoretic: a recorded request reveals nothing about the number, whatever computer is used. |
| **Data in transit** | Connections to our services negotiate hybrid post-quantum TLS (X25519 combined with ML-KEM-768) with clients that support it. |
| **Completed connections** | **Nothing to unlock.** Under the confirm-and-leave rule, a completed pair has deleted its envelopes, so a stolen copy of the store does not contain it. |
| **Signatures** (manifest, key chain) | Forging one needs a quantum computer at the moment of the attack, not a recording made today. The signature format already carries a version field for a move to ML-DSA (FIPS 204). |
| **The published directory** | Would become readable: the list of registered numbers and their public keys. That is the same "registered or not" fact any contact can already ask for, made free rather than rate-limited. |
| **A stolen copy of the store** | Would reveal the pairs that were mid-introduction, or waiting for an answer, at the moment it was copied. This is why records are short-lived. |

### 9.1 The post-quantum ratchet (specified, ready if needed)

Post-quantum key exchange standards such as ML-KEM need a round trip, while MCD's meeting address has to exist before the two phones have any channel. We designed a way around this: use the classical meeting address once, as a private channel, to run a post-quantum exchange, then move.

![Post-quantum ratchet](figures/figure-9.svg)

**Figure 9.** The ratchet. The match itself still happens at the first exchange, so connections are no slower. The post-quantum upgrade follows two syncs later.

What protects the new address is the post-quantum key exchange itself: a recorded ciphertext is useless without the matching private key, which never leaves the device. Moving off the classical address and deleting the records there removes the one record a quantum attacker could have labelled. The design has four strict requirements: the ML-KEM keys and randomness must be fresh and never derived from the classical key; the old record must be deleted on migration, once the other side has shown up at the new address, rather than left to expire; a peer that does not support the upgrade simply stays on the classical address; and the post-quantum state must stay on the device, never in a cloud backup. A phone that loses that state recovers by publishing a new key generation, which sends every pair back through a fresh introduction within about a day.

Since the confirm-and-leave rule, completed pairs leave the store altogether, which already achieves the ratchet's main goal for them. The ratchet stays specified for any future feature that needs a long-lived channel through the meeting point. Its version and field codes are reserved in today's envelope format (Appendix A.6).

## 10. Engineering for forgetfulness

Cryptography can be undone by an ordinary log file. MCD treats operational hygiene as part of the design, and tests it.

- **Never logged, anywhere:** meeting addresses and anything derived from them, redeemed tokens and their identifiers, phone numbers in any form, account tokens, and keys. Meeting addresses travel only in request bodies, never in URLs. Automated tests run each service, send a known address and token, and fail if either appears in any log, trace or metric.
- **Expiry that tells no time.** Each envelope's expiry is rounded up to the next midnight (UTC) after seven days, so every envelope written on a given day expires at the same instant. A copy of the store therefore cannot be lined up against request times using expiry timestamps.
- **Two stores, two opposite persistence choices.** The list of spent tokens is saved as an append-only log, because losing part of it would allow tokens to be spent twice. The envelope store is saved only as periodic snapshots, because an operation log would record the order of writes and which writes happened next to each other, which is exactly the information the design avoids keeping.
- **No tombstones.** Deleting an envelope removes it entirely, with no marker saying something used to be there.
- **The phone-number lookup table holds no numbers.** The directory's user records are filed under the scrambled label of section 8.1, not under the number.

## 11. What it does not protect, yet

A privacy design is only credible if its limits are stated as clearly as its strengths.

**Known limits**

- **Anyone with your number can learn that you are registered.** That is the price of the directory. Each such lookup is one guess against the asker's own verified daily allowance, and it never reveals whom you know.
- **The meeting point sees network addresses and timing.** Until requests go through an oblivious relay (RFC 9458, planned), the store could in principle notice the same network address at two meeting points. Phones are advised not to deposit in the same session as an identified directory lookup, and to vary when they sync.
- **A dishonest directory can attack one person at a time.** Self-checks and envelope comparisons make that attack visible across a person's contacts. A public transparency log will make it provable.
- **Unanswered interest lingers for a while.** An envelope nobody answers is re-posted for up to 90 days. It cannot be tied to names by anyone without both a copy of the store and the ability to break today's elliptic-curve cryptography.
- **A compromised phone is compromised.** An attacker who takes the device seed can derive every future key from it, so an ordinary key rotation does not help. Recovery means a fresh seed on a clean device and a phone-verified re-root (section 8.1), which replaces the key chain.

### On the roadmap

- **Private information retrieval** over the existing directory partitions, so phones download only the parts they need without revealing which.
- **Oblivious HTTP** in front of the meeting point, to remove the network-address link.
- **A split scrambling key** across two independent operators, so no single breach yields it. Clients would see no change.
- **Key transparency**, labelled by scrambled values (section 8.4), with independent auditors.
- **Dummy lookups and insertions**, to hide how many contacts a phone just added and how fast the service grows.

## 12. Standing on published work

MCD is an engineering synthesis. Its foundations come from researchers and standards bodies, and we name them gladly.

| Idea | Where it comes from | What MCD adds or changes |
|----|----|----|
| Contact discovery with an OPRF and a downloadable filter | Kales et al. (USENIX Security 2019), Hetz et al. (ESORICS 2023), RFC 9497 | A verifiable OPRF whose key is pinned through a signed, chained manifest, and a per-number quota weighted by attestation |
| Retrieving contacts' keys under OPRF-derived encryption | Chen, Huang, Laine and Rindal, labeled PSI (CCS 2018) | A tagless two-choice key table, the same size class as the filter, with random fill |
| Mutual discovery: connect only if both sides hold each other | Meadows (1986), Chaum et al. "UDM" (2016 to 2022), Hoepman (2022) | Keys published through the private directory, so no server holds any pair secret. Context binding that makes a wrong key fail quietly |
| Anonymous tokens | Privacy Pass, RFCs 9576 to 9578, RFC 9474 | Fixed weekly batches, attestation as a multiplier, no top-ups, a set degradation order, free deletion |
| Self-monitoring and comparing views of a key directory | CONIKS, IETF KEYTRANS, deployed messenger key verification | A self-check that gates every use of a directory version, and view comparison carried inside sealed envelopes |
| In-band post-quantum upgrade of a connection | ML-KEM (FIPS 203), PQXDH, SimpleX | A new meeting address derived from the hybrid secret, and recovery by key rotation |
| Deleting rendezvous state once used | Mailbox designs such as Magic Wormhole | The confirm-and-leave rule for a store whose only operation writes before it reads |

Everything in the right-hand column is specified precisely in Appendix A, so that others can build on it and nobody can later claim it as their own.

## A. Technical specification

This appendix states the mechanisms at the level of detail needed to reimplement them. Integers are unsigned big-endian unless stated. `||` is concatenation. `lp(s)` is `u8(len(s)) || s`. Labels are ASCII with no terminator. HKDF is HKDF-SHA-256 (RFC 5869). An empty salt is 32 zero octets.

### A.1 Identifiers, device seed and keys

Phone numbers are canonical E.164 strings including the leading `+`, matching `+[1-9][0-9]{0,14}`, produced on the device with a pinned release of the libphonenumber metadata. The manifest names that release so that a mismatch can be detected. The server never parses a phone number.

    seed        = 32 octets from a CSPRNG, kept on the device
    x_i         = HKDF(salt = "", ikm = seed, info = "nodle/mcd/device/v1/x" || u32(i), L = 64)
                  reduced mod ℓ (ristretto255 group order), little-endian; zero is rejected
    enroll_i    = HKDF(salt = "", ikm = seed, info = "nodle/mcd/device/v1/enroll" || u32(i), L = 32)
    X_pub_i     = x_i · B                       # discovery public key, ristretto255
    vk_enroll_i = Ed25519 public key of the secret key enroll_i

`i` is a key index local to the seed (0 for the first enrollment, plus one per rotation). It is not the published generation. A device that receives the seed without its index recovers it by deriving `X_pub_i` for increasing `i` until one matches its published key.

### A.2 Directory (Layer 1)

#### OPRF

RFC 9497 VOPRF (mode 0x01), suite ristretto255-SHA512, batched with one DLEQ proof per batch.

    k_epoch = DeriveKeyPair(seed_srv, "nodle/mcd/l1/v1/k_epoch" || u32(key_epoch))   # rotates
    k_log   = DeriveKeyPair(seed_srv, "nodle/mcd/l1/v1/k_log")                        # never rotates
    input   = "nodle/mcd/l1/v1/" || E164
    out     = Finalize(input) under k_epoch       # 64 octets

#### Membership filter

Partial-key cuckoo filter, `b = 3` slots per bucket, 32-bit tags, `m = 2^log2_m` buckets.

    i1        = u64_be(out[0..8])  mod m
    tag       = u32_be(out[8..12]), replaced by 1 if 0      # 0 marks an empty slot
    alt(i, t) = i XOR (u64_be(SHA-256("nodle/mcd/l1/v1/alt" || u32(t))[0..8]) mod m)
    i2        = alt(i1, tag)
    member    ⇔ tag ∈ bucket[i1] ∪ bucket[i2]

Buckets are 12 octets: occupied tags in ascending order, then zeros.

#### Key table (tagless, encrypted, size-aligned)

    m (key table) = m (filter)                    # the key table adds nothing to what the filter shows
    h1         = u64_be(out[16..24]) mod m
    h2         = u64_be(out[24..32]) mod m
    record_key = HKDF(salt = u64(manifest_epoch), ikm = out, info = "nodle/mcd/l1/v1/record", L = 32)
    record     = ChaCha20-Poly1305(record_key, nonce = 0^12, ad = "", X_pub || u32(generation))  # 52 octets

- Two-choice cuckoo placement into buckets `h1`, `h2`, three 52-octet records per bucket. No tag, fingerprint or index is stored with a record.
- Empty slots are filled with 52 octets from a CSPRNG. Slot order inside a bucket carries no meaning.
- Lookup trial-decrypts all records in both buckets (at most six). The record that authenticates is the result. The builder guarantees that no two users in one build share a record key.
- The fixed nonce is used because each key seals one plaintext: the key is salted with the build epoch, so a user's key changes with every build.
- "Filter says member, nothing opens" is a defined anomaly, counted and reported, never silently treated as "not registered".

#### Partitions and manifest

Each artifact is cut into partitions of `2^p` contiguous buckets (default `p = 18` for the filter, 14 for the key table, both capped at `log2_m`), addressed without rehashing, each listed by SHA-256 in the manifest. Manifest body fields, in order: `"MCDM"`, `format_version`, `sig_suite`, `epoch` (u64, strictly increasing), `prev_manifest_hash` (SHA-256 of the previous body), `key_epoch`, `oprf_public_key` (`k_epoch·B`), `log_public_key` (`k_log·B`), `log_root` (reserved), `api_endpoint`, `phone_metadata_version`, then one block per artifact (`log2_m`, `b`, `slot_len`, `log2_partition_buckets`, `partition_count`, partition hashes).

    signature = Ed25519-Sign(sk_manifest, "nodle/mcd/l1/v1/manifest" || body)

The manifest signing key is pinned in the client. Clients reject a non-increasing epoch, a broken hash chain, any partition whose hash differs, and artifacts whose `log2_m` differ.

#### Quota

One unit per evaluated element, charged for the whole batch before evaluation, counted per verified phone number (shared by up to five devices), in fixed UTC-day windows. Daily limits by device attestation tier: unattested 5, basic 10, device 100, strong 500. The access token carries a per-audience pairwise pseudonymous subject, never the number or a wallet address.

### A.3 Enrollment chain

    out_log = Finalize(input) under k_log
    label   = SHA-256("nodle/mcd/l1/v1/log-label" || out_log)                    # 32 octets, for life
    msg     = "nodle/mcd/l1/v1/enroll" || u8(suite) || u8(kind) || label
              || u32(generation) || prev || X_pub || vk_enroll                   # 156 octets
    sig     = Ed25519-Sign(signer, msg)
    prev    = SHA-256(msg_prev || sig_prev), or 0^32 for a root

| kind | generation | signer | authorization |
|----|----|----|----|
| 1 root | 0 | this generation's signing key (possession) | phone-verification grant |
| 2 re-root | current + 1 | this generation's signing key (possession) | phone-verification grant, at most one per number per day |
| 3 rotation | current + 1 | the **current** generation's signing key | none |

The grant is a single-use token valid for 300 seconds, issued after phone verification. It carries the verified number and `pk = base64url(SHA-256("nodle/mcd/l1/v1/grant" || u8(suite) || X_pub || vk_enroll))`, a commitment to *both* new public keys, which the issuer copies without interpreting. The directory verifies the grant, checks the number and the commitment, stores the record under `label`, and discards the grant. Records are kept server-side and never enter the published artifacts. The user table is keyed by `label` and stores no phone number.

### A.4 Self-record check

On each verified manifest, before any other lookup, the client evaluates the OPRF on its own number, resolves its own key-table record and classifies the result as *match*, *missing*, *stale generation* or *substituted key*. Until the result is *match* for that manifest, the client library refuses peer lookups and refuses to produce the directory view (A.5) that every Layer 2 envelope must carry. A later failed check for a newer manifest revokes the views issued under earlier ones.

### A.5 Pair derivations

    S    = x · peer_pub                          # reject identity, non-canonical keys, zero x
    lo, hi = the two E164 strings in byte-wise lexicographic order ("+12" < "+9")
    side = 0 if own E164 == lo else 1           # own number == peer's: derive nothing
    ctx  = "nodle/mcd/l2/v1" || lp(lo) || lp(hi) || lo_pub || hi_pub || u32(gen_lo) || u32(gen_hi)
    idx  = HKDF(salt = "", ikm = S, info = "nodle/mcd/l2/v1/idx"  || ctx, L = 32)
    k_lo = HKDF(salt = "", ikm = S, info = "nodle/mcd/l2/v1/env0" || ctx, L = 32)
    k_hi = HKDF(salt = "", ikm = S, info = "nodle/mcd/l2/v1/env1" || ctx, L = 32)

Side 0 seals under `k_lo`, side 1 under `k_hi`. Length prefixes and fixed widths make `ctx` unambiguous, for example generations (1, 23) and (12, 3) differ. A key published under the wrong number gives the two sides different `ctx`, hence different `idx`.

### A.6 Payload and envelope

| Offset | Size | Field | Value |
|----|----|----|----|
| 0 | 1 | `suite` | 0x01 = ristretto255 DH, HKDF-SHA-256, ChaCha20-Poly1305. 0x02 reserved for the ML-KEM-768 ratchet |
| 1 | 4 | `day` | `floor(unix_seconds / 86400)` by the sender's clock |
| 5 | 1 | `field_tag` | 0x01 connection material. 0x02 ratchet KEM public key, 0x03 ratchet ciphertext (reserved) |
| 6 | 1 | `flags` | bit 0 = `ack`. Other bits ignored on receipt |
| 7 | 8 | `manifest_epoch` | newest verified manifest epoch |
| 15 | 32 | `manifest_hash` | SHA-256 of that manifest's body |
| 47 | 1 | `value_len` | 0 to 180 |
| 48 | value_len | `value` | connection material, opaque |
| 48 + value_len | rest | extension | zero on send, ignored on receipt. Total payload is always 228 octets |

    ad       = idx || u8(side)                                  # sender's side
    envelope = nonce(12, CSPRNG, fresh per seal) || ChaCha20-Poly1305(k_side, nonce, ad, payload)
             = 12 + 228 + 16 = 256 octets

An envelope *fails to open* if it is not 256 octets, fails authentication, has another `suite`, or has `value_len` above 180. That outcome, an unknown `field_tag`, and a rejected `day` are all ordinary results, never exceptions. Each is counted in a persistent per-device counter reported only as a delta with no identifier.

#### Freshness

With `today` the receiver's UTC day, an envelope completes no introduction if `today − day > 21`, if `day − today > 1`, or if `day` is lower than a day already accepted from that peer at that `idx`. An equal day is accepted.

#### Directory-view comparison

Same epoch as a verified local manifest: compare hashes at once. Sender ahead: keep the pair and compare when that epoch is verified, even after the pair has left the store. Sender behind: compare against the kept hash for that epoch if any. A mismatch is counted and reported as an unverified signal. It never alone triggers a hard failure, and never changes whether the envelope opens. A fork is proven only by two directory-signed bodies for one epoch.

### A.7 Meeting-point store

    POST /v1/sync  {"idx": "<64 lowercase hex>", "side": 0|1, "envelopes": ["<512 lowercase hex>"]}
                   + one Privacy Pass token
      → atomically replace the caller's whole side with the given envelopes (1 per side in v1),
        and return the other side's envelopes if present
    POST /v1/drop  {"idx": "<64 lowercase hex>", "side": 0|1}       # no token, no response body
      → delete the caller's record, leaving no tombstone

- No read without a write. An empty envelope list is rejected. An occupied side is overwritten, never refused.
- `idx` only ever appears in the request body. Non-canonical spellings are rejected.
- Every record has the same time-to-live of seven days, with the expiry set as an absolute timestamp rounded up to the next 00:00 UTC after `now + TTL`. There is no client-supplied TTL class, which would label records by phase.
- Envelope persistence uses periodic snapshots only. Spent-token persistence uses an append-only log. The two are separate instances.

### A.8 Confirm and leave

    state per (idx, side): have_peer_env, seen_peer_ack, own_ack_stored   (all false at start)

    each sync writes an envelope with ack = have_peer_env; on a successful response R:
      if R's peer side holds an envelope E that opens and passes the A.6 checks:
          first_sighting = E.ack and not seen_peer_ack
          have_peer_env  = true
          if E.ack: seen_peer_ack = true
          if first_sighting and own_ack_stored:          # rule 1
              drop(idx, side); stop
      else if R's peer side is empty and seen_peer_ack:  # rule 2: the peer acked earlier, now gone
          drop(idx, side); stop
      # a peer envelope that fails to open or fails the checks is counted and ignored:
      # the peer side is not empty, so it never triggers rule 2
      own_ack_stored = own_ack_stored or (this sync wrote ack)
      # an empty peer side without an earlier peer ack never causes a drop

    lost response after a write: retry once after 2 s + uniform(0, 500 ms), with a fresh
    envelope and a fresh token, so the client learns whether its ack is stored
    unanswered: re-assert daily for at most 90 days, then retry monthly
    new peer generation ⇒ new idx ⇒ the pair introduces itself again

Rule 1 is sound only on the first sighting: the previous sync showed no peer ack, so the peer wrote its acked envelope after this side's ack was stored, and the store returned that ack to the peer in the same atomic step. Applied to later syncs, the rule lets a side leave before the peer has read its ack whenever the two phones' daily order flips. Both sides cannot each have written their ack after the other's, so at least one side of every introduction can leave by rule 1. In simulation (583 matched pairs) the rule stranded no pair with no faults or with half of all days skipped.

### A.9 Anonymous write tokens

- Privacy Pass token type 0x0002 (blind RSA 2048, RSABSSA-SHA384-PSS-Deterministic, publicly verifiable). Batch issuance as a vector of token requests in one call.
- `TokenChallenge` with an empty `redemption_context` (so tokens can be pre-minted offline), and `issuer_name` and `origin_info` fixed per environment. The store compares the challenge digest against a configured set of accepted digests, so tokens minted for another origin do not redeem here.
- Issuer keys rotate weekly. The store accepts a key only while it is in the last-fetched issuer directory and less than two weeks after its start. Spent nonces are kept for two weeks plus one hour.
- Allotment: a fixed batch per verified phone number per week, independent of claimed activity, weighted by attestation tier (ratios 1 : 1 : 1.2 : 1.5), shared by up to five devices on the number.
- Depletion: no top-up request. Finish in-progress introductions first, then spread unmatched re-assertions over the remaining budget. `drop` costs nothing.
- The token store is device-only cache. After a restore from backup it is empty and is refilled from the existing session without re-verifying the phone.

### A.10 Post-quantum ratchet (specified, not deployed)

Runs in its own namespace with a fixed 1280-octet envelope, because an ML-KEM-768 public key (1184 octets) and ciphertext (1088 octets) do not fit 256 octets. One field per envelope, so a side holds up to two envelopes (key, then ciphertext) at one index. The design is fixed at the level below. Its byte layout has not been frozen, and the layout given here is illustrative: the A.6 header with `suite = 0x02` and `value_len` widened to a `u16`.

| Offset | Size | Field | Value |
|----|----|----|----|
| 0 to 46 | 47 | as A.6 | `suite = 0x02`, `day`, `field_tag` (0x01 connection material, 0x02 KEM public key, 0x03 ciphertext), `flags`, `manifest_epoch`, `manifest_hash` |
| 47 | 2 | `value_len` | `u16`, at most 1203. Exactly 1184 for tag 0x02 and 1088 for tag 0x03, otherwise the envelope fails to open |
| 49 | value_len | `value` | the field |
| 49 + value_len | rest | padding | zero on send, ignored on receipt. Payload is always 1252 octets, so the envelope is 12 + 1252 + 16 = 1280 |

    each side: (kem_pk, kem_sk) = ML-KEM-768.KeyGen() with fresh randomness, never derived from x
    lo posts kem_pk_lo, hi posts kem_pk_hi at idx (sealed as in A.6, field_tag 0x02)
    (ct_lo, ss_lo) = Encap(kem_pk_hi) by lo      ss_lo = Decap(kem_sk_hi, ct_lo) by hi
    (ct_hi, ss_hi) = Encap(kem_pk_lo) by hi      ss_hi = Decap(kem_sk_lo, ct_hi) by lo
                (ciphertexts posted at idx, field_tag 0x03)
    ctx_pq  = ctx || "mlkem768" || kem_pk_lo || kem_pk_hi
    idx_pq  = HKDF(ikm = S || ss_lo || ss_hi, info = "idx-pq"  || ctx_pq)
    k_pq_lo = HKDF(ikm = S || ss_lo || ss_hi, info = "env-pq0" || ctx_pq)
    k_pq_hi = HKDF(ikm = S || ss_lo || ss_hi, info = "env-pq1" || ctx_pq)
    then: sync(idx_pq, side, envelope), keeping the record at idx (with this side's ct) in place
    drop(idx, side) only after a sync at idx_pq returns the peer's envelope, opened under k_pq

- **Migration is confirmed before the classical record goes.** Holding both `ss` does not show that the peer has read this side's ciphertext. Dropping at once could delete that ciphertext before the peer fetches it, leaving the peer unable to derive `idx_pq`. So a side keeps re-asserting at `idx` until the peer's envelope authenticates at `idx_pq`. Only the peer can produce it, and only after deriving both secrets. The side that derives last finds its peer already at `idx_pq` and drops at once. The other drops on its next sync there.
- Each side follows up in the same session in which it learns the peer's key, so the exchange completes two sync cadences after the match. The match itself still completes on the first exchange at `idx`.
- Requirements: (1) neither the KEM key pair nor the encapsulation randomness may derive from `x`, and the client stores `kem_sk` and both `ss`; (2) the record at `idx` is dropped on migration, not left to expire; (3) a peer whose envelope carries no KEM key stays at `idx`, silently; (4) `kem_sk` and both `ss` are device-only and never synced to any cloud backup.
- Recovery from lost ratchet state is rotation of the discovery key: a new generation changes `ctx`, hence every pair's `idx`, and every pair re-bootstraps on the next directory update.
- Security rationale: a store dump taken after migration contains no record at the classical `idx`. The record at `idx_pq` requires both `ss`, which ML-KEM (IND-CCA) protects from anyone without a `kem_sk`. Captured ciphertexts reveal no `ss`. A dump taken before migration still shows the pair at `idx`. An observer present across the migration can link `idx` to `idx_pq` by correlation, not by cryptography.
- Signature migration to ML-DSA rides an ordinary generation bump through the `suite` byte of A.3 and the manifest's `sig_suite`.

### A.11 Operational rules

- Never in any log, span, metric label, trace or error report: `idx` or anything derived from it; a redeemed token, its nonce or its key id; any phone number; bearer tokens; discovery keys or private keys. A test runs each service with a planted index and nonce and fails if either is emitted.
- Client guidance: do not deposit in the same session as an identified directory lookup, and randomise the sync window.
- Planned: dummy OPRF queries and dummy directory insertions; oblivious HTTP (RFC 9458) in front of the store; two-server private information retrieval over the existing partitions; a two-operator OPRF chain (`k = k1·k2`) composed server-side behind one endpoint; a key transparency log in the IETF KEYTRANS shape whose labels are the `label` values of A.3.

## B. Glossary

|  |  |
|----|----|
| **OPRF** | Oblivious pseudorandom function. A server applies a secret key to your input without seeing the input, and you receive the result without learning the key. |
| **Verifiable** | The server also proves it used the same key as everyone else. |
| **Cuckoo filter** | A compact structure for "is this item in the set?", where each item has two possible buckets. |
| **Manifest** | A small signed index describing one version of the directory files. |
| **Diffie-Hellman** | A way for two parties to compute the same secret from one private key and the other's public key, without exchanging messages. |
| **HKDF** | A standard way to turn one secret into several independent keys. |
| **AEAD** | Encryption that also detects any tampering (here ChaCha20-Poly1305). |
| **Privacy Pass** | An IETF standard for anonymous tokens: proof that you are allowed to do something, without saying who you are. |
| **ML-KEM, ML-DSA** | The US standards for post-quantum key exchange and signatures (FIPS 203 and 204, 2024). |
| **Key transparency** | A public, append-only log of which key belongs to which account, so that substitution can be detected. |
| **Attestation** | A signal from Apple or Google that a request comes from a genuine app on a genuine device. |

## C. References

1.  D. Kales, C. Rechberger, T. Schneider, M. Senker, C. Weinert. *Mobile Private Contact Discovery at Scale.* USENIX Security 2019. IACR ePrint 2019/517.
2.  L. Hetz, T. Schneider, C. Weinert. *Scaling Mobile Private Contact Discovery to Billions of Users.* ESORICS 2023. IACR ePrint 2023/758.
3.  H. Chen, Z. Huang, K. Laine, P. Rindal. *Labeled PSI from Fully Homomorphic Encryption with Malicious Security.* ACM CCS 2018. IACR ePrint 2018/787.
4.  J.-H. Hoepman. *Mutual Contact Discovery.* arXiv 2209.12003, 2022 (revised 2023).
5.  D. Chaum et al. *UDM: Private User Discovery with Minimal Information Disclosure.* Cryptologia, 2022.
6.  C. Meadows. *A More Efficient Cryptographic Matchmaking Protocol for Use in the Absence of a Continuously Available Third Party.* IEEE Symposium on Security and Privacy, 1986.
7.  C. Hagen, C. Weinert, C. Sendner, A. Dmitrienko, T. Schneider. *All the Numbers are US: Large-scale Abuse of Contact Discovery in Mobile Messengers.* NDSS 2021.
8.  D. Kogan, H. Corrigan-Gibbs. *Private Blocklist Lookups with Checklist.* USENIX Security 2021.
9.  RFC 9497. *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups.* 2023.
10. RFC 9576, 9577, 9578. *Privacy Pass: architecture, HTTP authentication scheme, issuance protocols.* 2024.
11. RFC 9474. *RSA Blind Signatures.* 2023.
12. RFC 9458. *Oblivious HTTP.* 2024.
13. RFC 5869. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* 2010.
14. NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). 2024.
15. IETF KEYTRANS working group. *Key Transparency Architecture* and *Key Transparency Protocol*, Internet-Drafts.
16. M. Melara et al. *CONIKS: Bringing Key Transparency to End Users.* USENIX Security 2015.
17. B. Fan, D. Andersen, M. Kaminsky, M. Mitzenmacher. *Cuckoo Filter: Practically Better Than Bloom.* CoNEXT 2014.
18. M. Marlinspike. *The Difficulty of Private Contact Discovery.* Signal blog, 2014.
19. Enumeration of about 3.5 billion WhatsApp accounts. arXiv 2511.20252, 2025.

Mutual Contact Discovery lite paper, version 1.0, December 2026. Published by Nodle as a technical disclosure. © 2026 Intergalactic Labs Inc.
