# CLAUDE.md, working instructions for vouchryx

Process and invariants only. **No status**: status goes stale and a stale
instruction file is worse than none. For where the code is, read the tests and
`README.md`'s Limits section.

## Read before you change anything

1. `README.md`, and specifically Limits. Three of the entries there are
   properties somebody will otherwise assume this service has.
2. **agent-passport SPEC**, sections 2, 5 and 6.2. This service exists because
   section 2 disclaims proof-of-possession and freshness; section 5 defines the
   delegation chain this maps onto; 6.2 registers the `vouchryx` row.
3. **RFC 8693** (token exchange) and **RFC 9449** (DPoP). When the code and an
   RFC disagree, the RFC wins and the code is the bug.
4. `~/Development/agent-identity-plan-2026-08-25.md`, block A. This repository
   is A1. A2 through A5 are not built and this file must not imply they are.

## What this is

A token-exchange service. It turns a subject token and an actor token into a
short-lived JWT whose `act` claim nests the delegation chain and whose `cnf.jkt`
binds it to a key the caller proved possession of.

It is defensive. It exists so an organisation can prove and end its own agents'
authority. Never describe it, in code, docs or commit messages, as tooling for
acting against anyone else.

## Invariants

**The text of invariant N is `docs/invariants/N.md`.** Below are only the titles. A title is not the rule: before changing
code, open every invariant the change can touch. Find them by the function, setting or file you are about to change, then
by area below:

```sh
grep -lF 'VOUCHRYX_SIGNER' docs/invariants/*.md
```

A new rule gets its own file, a line below and a gate or test wherever it can be checked, in the same session (how:
`docs/invariants/README.md`). Long text does not come back into this file: `scripts/invariants-are-indexed.sh` holds its size.
`@decided 2026-12-18`: every design this file once called open to reversal
(invariants 18, 22, 23, and 25 to 39) is confirmed as the 1.0 contract. A change
to any of them after 1.0 needs a major version; `COMPATIBILITY.md` lists what
is frozen. Where an invariant says "confirmed for 1.0", that is this decision.

### Tokens, proofs and exchange

- 1 The permitted algorithms come from the KEY TYPE, never from the token header.
- 2 A token is verified with the key it names and no other.
- 3 The chain grows at the end and keeps its root.
- 4 A proof is signed by the key it carries.
- 13 A bound token is exchanged only by its holder, and the key the result is bound to is never the presenter's choice.
- 15 Scope follows the token.
- 16 A malformed but non-empty value is not a well-formed one, at startup and at the proof check.
- 22 The audience a token is issued for comes from an allow-list.
- 24 The agent token's shape is a contract, because the doors verify it offline.
- 26 A subject token that carries no key is exchanged only when its issuer is marked as one that sends such tokens.
- 31 An actor credential names the key the delegation is bound to, and one that names none is refused, on a first hop as on a hand-off.

### Refusals, records and events

- 5 A refusal says nothing about which check failed, and says everything to the record.
- 10 Severity is fixed per event type here.
- 11 A refusal that reaches nobody is not a refusal, it is a silence.
- 39 Every action that ends or gives back an authority is a line of the audit journal, written in the same step as the action and before it is answered.

### Revocation and bans

- 6 A revocation carries an actor and a reason, and the record of it outlives the list entry.
- 7 Revoking is not banning.
- 14 A revoked token issues nothing, and a subject revocation names a party wherever it stands in the chain.
- 17 A revocation outlives the process that recorded it.
- 21 The public revocation list says what is revoked, and never who revoked it or why.
- 25 A ban stops a party with one call and holds until it is lifted.
- 30 A revoke key does only what it was given, for the parties it was given.
- 38 One process owns a revocation store, and a second refuses to start.

### Signing keys and rotation

- 9 The published set carries no private member.
- 27 In keyryx mode the only key that signs a token is the working key Keyryx certified, and it signs only while that certification is valid.
- 28 A working key is used only when its statement verifies against the pinned delegation root.
- 29 An issuer's key set is the one its file holds now, not the one it held at start.
- 32 In file mode a rotation publishes the next key before it signs and keeps the previous key published after, and the keys published beside the file key never sign.

### Agents, workloads and Cross App Access

- 18 A jwt-bearer redemption (Cross App Access, `internal/xaa`) is checked in one fixed order, and every refusal is oracle-free.
- 19 No refresh token is ever issued on this path, its TTL is capped at five minutes independently of `VOUCHRYX_TTL_SECONDS`, and its audience is always the resource selected, never a value the request supplies on its own.
- 20 A Cross App Access client's secret is held only as a digest, and the grant is closed by construction while none is configured.
- 23 An agent's own credential comes from one grant, closed until an agent is enrolled, and each agent proves itself one way.
- 33 An agent is enrolled and removed without a restart, and a list this service cannot read in full never replaces the one it holds.
- 35 An agents file that names no agent enrols nobody, and an agent the file no longer names loses every token it holds.

### Peer sites

- 34 A peer site's agent token is taken only bound, short-lived and once, and names only an agent bound to that peer.
- 36 A peer site's agent is exchanged only against that peer's own signed revocation list, read here from a file, and a list nobody can vouch for refuses.
- 37 This site's list is served signed, one list per second, and a peer's subject revocation is mirrored onto the agent bound to it here, once per process.

### Configuration, the stack and gates

- 8 A missing or malformed configuration aborts the process.
- 12 What this repository contributes to a running stack is declared HERE and proved by running.
- 40 `CLAUDE.md` carries every invariant by number and title, and the text lives in one file per invariant.


## Tier

**T3** for anything touching `jose`, `dpop`, `exchange`, `config` or the token
path in `api`: these are authorization decisions where a wrong answer is silent.
That means mutation testing of the product code, not only tests that pass.

Plant the fault, run the suite, and require a named test to catch it. Ten were
planted when this repository was written and one survived; that survivor is
invariant 2. Record which test caught which mutant in the report.

## Dependencies

**One**, `agent-stack-go`, for the shared event envelope. The JOSE work is
standard library on purpose, and not out of principle: what this needs is two
hundred lines, and the security-critical part is the REFUSING, which a library
would do on our behalf and which this repository would then be trusting rather
than making. trailryx wrote its own P-384 verifier for the same reason.

Adding a second runtime dependency is a decision to argue in the pull request,
not a convenience.

## What must never be added without a conversation

- **An introspection endpoint.** It puts this service on the request path of
  every enforcement point at once. Verification is a library (plan item A2).
- **A TTL longer than the cap.** A long-lived delegation token is the thing this
  service exists to avoid.
- **Any path that reads a private key into something serialisable.**
- **A fallback to the file key while no working key is certified** (invariant 27).
- **A second place that signs a token**, outside `internal/signer` (invariant 27).
- **A working key used before its statement verifies** (invariant 28).


## Distribution

Published as a container image, `ghcr.io/taipanbox/vouchryx`, built by
`.github/workflows/release.yml` on a `v*` tag push: static, distroless,
non-root, `linux/amd64` and `linux/arm64` built natively and merged by digest,
signed keyless with cosign, an SBOM and a build-provenance attestation
attached. The first tag was v0.1.0 (2026-09-27).

**Every base image in `Dockerfile` is pinned by digest, never by a tag
alone.** A tag can move under an operator without anyone choosing that; a
digest cannot, and pinning only the published image while its own inputs
float would sign a build without pinning what went into it. *(gate:
`scripts/base-images-pinned-by-digest.sh`; 2 cases in `gates-have-teeth.sh`)*

The version a binary reports (`main.version` in both `cmd/vouchryx` and
`cmd/vouchryx-demo`, `"dev"` unless overridden) is stamped at build time via
`-ldflags`, from the `VERSION` build-arg the release workflow sets to the tag
name; `vouchryx` logs it once at startup, `vouchryx-demo version` prints it.
This is a diagnostic, not a security property, exactly like the rest of
`vouchryx-demo` (see "What this is" and the demo tool's own doc comment).

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with gremlins v0.6.0 and puts the count of killed and surviving mutants on the run page. Measured, not gated: no score is required yet.
