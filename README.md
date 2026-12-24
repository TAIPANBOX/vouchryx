<div align="center">

# vouchryx - the delegation plane

**A delegation an agent can prove it holds, and that a person can end.**

[![CI](https://github.com/TAIPANBOX/vouchryx/actions/workflows/ci.yml/badge.svg)](https://github.com/TAIPANBOX/vouchryx/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)
![tests](https://img.shields.io/badge/tests-878-brightgreen.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Status](https://img.shields.io/badge/runtime%20dependencies-1-blue.svg)

<img src="docs/architecture.png" alt="vouchryx architecture: a subject token, an actor token and a DPoP proof are exchanged for a short-lived JWT carrying nested act and the caller key thumbprint, an enforcement point verifies it offline against the JWKS, and a revocation carrying an actor and a reason ends it before it expires" width="960">

</div>

RFC 8693 token exchange with nested `act`, sender-constrained by RFC 9449 DPoP.
Short-lived tokens, a revocation list an enforcement point can poll and act on,
and public keys anybody can verify against offline.

<div align="center">

<img src="docs/axes.png" alt="Two switches on different axes: TokenFuse refuses a call with a 402 before the provider bills, which is the wrong answer to a compromised delegation where the spend is affordable; revoking ends the right to act for somebody at every enforcement point at once" width="960">

<sub>The same service as its room on <a href="https://it-rat.com/services/vouchryx.html">it-rat.com</a> draws it.</sub>

</div>

<div align="center">

<img src="assets/diagram.svg" alt="Vouchryx loop: a subject token, an actor token and a DPoP proof are exchanged at POST /v1/token for a five-minute JWT carrying nested act and the holder key's thumbprint; the enforcement point verifies it offline against published keys and polls /v1/revocations, which carries an as_of timestamp, so nothing asks vouchryx at request time" width="960">

<sub>The same service as its room on <a href="https://it-rat.com/services/vouchryx.html">it-rat.com</a> draws it, lifted from that page so the two cannot drift apart.</sub>

</div>

---

## Where this fits in the stack

Vouchryx is the delegation plane: it issues the proof the Agent Passport spec
deliberately does not, and it is the only place in the stack where an authority
can be ended without waiting for anything to expire.

```mermaid
flowchart TB
  Agent["AI agent (any framework)"] -->|"LLM call (base-URL swap)"| TF["TokenFuse proxy: spend + enforcement"]
  TF -->|"POST /v1/decide (PEP)"| WX["Wardryx: policy PDP"]
  WX -.->|"allow / deny / hold"| TF
  TF -->|"cheapest model, budget OK"| LLM[("LLM provider")]
  TF -->|"CallRecords"| CL["TokenFuse Cloud: control plane, incidents, replay, evidence, kill-switch"]
  VCX["Vouchryx: delegation proved, and endable"] -->|"short-lived token: act + cnf"| TF
  TF -.->|"polls /v1/revocations"| VCX
  VCX ==>|"delegation_issued / denied / revoked"| BUS
  TF ==>|"agent-event NDJSON"| BUS{{"agent-event bus + Agent Passport"}}
  WX ==> BUS
  Agent -->|"web fetch: MCP tools/call"| BRK["TokenFuse MCP broker: the scopyx key from its vault, the run labelled from the act"]
  BRK -->|"last hop"| SCX["Scopyx: governed web egress"]
  BRK -->|"observed act"| TF
  Agent -.->|"or direct, key in a header"| SCX
  SCX -->|"POST /v1/decide"| WX
  SCX ==>|"web_fetch / web_blocked"| BUS
  ENG["Engram: memory"] -->|"reflect via base_url"| TF
  ENG ==> BUS
  BUS ==> IDX["Idryx: identity graph, detectors, Agent-BOM"]
  IDX ==>|"identity_finding"| BUS
  BUS ==> QX["Qryx: crypto / PQC, passport + hash-chain scan"]
  QX ==>|"crypto events"| BUS
  BUS ==> VX["Verdryx: quality / drift"]
  VX ==>|"quality events"| BUS
  VX ==>|"slo_burn: a policy can hold the agent"| WX
  TF -->|"outcome-tagged traces"| VX
  MX["Mockryx: pre-prod safety rehearsal"] -->|"hostile scenarios"| TF
  MX ==>|"sim events"| BUS
  BILL[("cloud, SaaS and model bills")] --> CC["CostCrew: the bill, worked by a crew of agents"]
  CC ==>|"spend_spike / budget_threshold / crew moves"| BUS
  BUS ==> TRX["Trailryx: the record plane, sealed and packed"]
  BUS ==> HX["reads the log, mails you (heraldyx)"]
  HX -->|"one mail, a view and never an action"| OPS["your mailbox"]
  HX ==>|"alert_sent"| HJ[("heraldyx's own hash-chained journal, not this bus")]
  YOU(["you, in a browser over your own tunnel"]) --> GX[["Genaryx: the console over all of it"]]
  GX -->|"commands: the kill, an approval, a policy"| CL
  GX -->|"signed commands"| WX
  GX ==>|"console_command"| BUS
  GX -.->|"reads it"| IDX
  GX -.->|"reads it"| QX
  GX -.->|"reads it"| VX
  GX -.->|"reads it"| MX
  GX -.->|"reads it"| ENG
  GX -.->|"reads it"| SCX
  GX -.->|"reads it"| CC
  TFP["terraform-provider-taipan"] -->|"budgets + passports as code"| CL
  ASG[["agent-stack-go: shared Go contract"]] -.->|imported by| IDX
  ASG -.->|imported by| WX
  ASG -.->|imported by| MX
  ASG -.->|imported by| TFP
  ASG -.->|imported by| HX
  ASG -.->|imported by| QX
  SPEC[["agent-passport: the spec"]] -.->|governs| BUS
```

## The gap it closes

`agent-passport` SPEC section 2 disclaims two things deliberately:

> Not an authentication protocol. The Passport names an agent; it does not
> prove possession.

> Not a freshness claim. The delegation chain records who acted on behalf of
> whom, not when.

So the estate holds the **record** of a delegation and points at a mechanism
that did not exist. This is that mechanism. Nothing here replaces
`on_behalf_of`; this is what makes it provable and what lets it be ended.

TokenFuse's kill switch stops **money**: a 402 mid-run, before the provider
bills. Revoking a delegation stops **authority**: the right to act on somebody's
behalf ends at every enforcement point at once, whatever the token says. Same
switch, different axis, and the second is the one an incident needs.

## Surface

| | |
|---|---|
| `POST /v1/token` | RFC 8693 exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`). Input: `subject_token` and `actor_token`, plus a `DPoP` header. Output: a short-lived JWT with nested `act` and `cnf.jkt`. Since 2026-09-24, the same route also runs Cross App Access's jwt-bearer grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<ID-JAG>`, `client_secret_basic`); see "Cross App Access" below. And `grant_type=client_credentials`: an agent's own five-minute credential, for an agent enrolled in `VOUCHRYX_AGENTS`, with a mandatory `DPoP` header; see "An agent's own credential" below. |
| `POST /v1/revoke` | By `jti` for one token, or by `subject` for every token naming that agent anywhere in its chain: at this door since 2026-09-17, and at the enforcement points from agent-stack-go#61 and tokenfuse#298 on. `actor` and `reason` are required. A `jti` revocation ends one token, not the ones already exchanged from it. With `"ban": true` (a `subject` only) it is also a ban: nothing names that party again until the ban is lifted. A scoped key (`key|rights|prefix` in `VOUCHRYX_REVOKE_KEYS`) does only the rights it names, for subjects under its prefix, never by `jti`; anything else is 403 (invariant 30). A scoped key holds at most 1,000 live entries under its prefix and never the last 1,000 of the list; past that it is `503` with no `"revoked"` member, so nothing is in force. With `VOUCHRYX_AUDIT_PATH` set every request a valid key makes with a readable body is a line of the audit journal, applied or refused; a revocation the journal cannot take stays in force and answers `503` with `"revoked": true` beside the error (and `"banned": true` for a ban), and the same revocation repeated by the same actor for the same reason is held once, so a retry neither grows the list nor fills it. |
| `POST /v1/revoke/lift` | Ends a ban. Same keys as `/v1/revoke`; `subject`, `actor` and `reason` required, and the subject must be banned. It never un-revokes: what the party held when it was banned stays revoked. With `VOUCHRYX_AUDIT_PATH` set it is a line of the audit journal before it is answered, and it is refused (`503`) while the journal takes no more lines; a lift whose own line was the first to fail is in force and says `"lifted": true` beside its `503`. |
| `GET /v1/revocations` | What enforcement points poll, with no credential. Carries `as_of`, so an empty list and an unreachable service are not the same answer. Each entry carries only what a verifier needs to refuse a token: `jti`, `subject`, `issued_before`, `expires`. It does **not** carry the `actor` or the `reason` of the revocation: those stay in the operator's record (the audit journal, the event stream and the `VOUCHRYX_REVOCATIONS_PATH` store), so the public list does not say who revoked a token or why. |
| `GET /v1/revocations.jws` | The same list, signed, for another site's vouchryx to read (CLAUDE.md invariant 37): a compact JWS, header `typ: vouchryx-revocations+jwt`, signed by this service's signing key, its body `iss`, `as_of` and the same four members per entry, with no credential. Never two different lists for one `as_of`. `503` while no key is certified. |
| `GET /.well-known/jwks.json` | Public keys, so verification is offline. In file mode the file key first, then the keys `VOUCHRYX_SIGNING_KEYS_PUBLISHED` names, with `Cache-Control: public, max-age=60`. |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata: this service's own endpoints and grants. Names no trusted issuer and no configured client. |
| `GET /healthz` | With no credential. `200` once the process is listening; in keyryx mode (`VOUCHRYX_SIGNER=keyryx`) `503` until a working key is certified, and while its statement does not verify against the pinned root (the reason is in the log), so it then reads as readiness (see Limits). While the audit journal takes no more lines it stays `200` and says `{"audit_journal":"not_durable"}`, because tokens are still issued. |

There is deliberately **no introspection endpoint**. It would put this service
on the request path of every enforcement point at once.

## Install

Pull the published image (`ghcr.io/taipanbox/vouchryx:v1.0.2`, built for
`linux/amd64` and `linux/arm64` by `.github/workflows/release.yml`, signed
keyless and carrying an SBOM and a provenance attestation), or build from
source.

```sh
docker pull ghcr.io/taipanbox/vouchryx:v1.0.2

docker run --rm -p 4310:4310 \
  -e VOUCHRYX_ADDR=0.0.0.0:4310 \
  -e VOUCHRYX_ISSUER=https://vouchryx.example.com \
  -e VOUCHRYX_SIGNING_KEY=/keys/signing.pem \
  -e VOUCHRYX_TRUSTED_ISSUERS='https://idp.example.com|https://vouchryx.example.com|/keys/idp.jwks.json' \
  -v "$(pwd)/keys":/keys:ro \
  ghcr.io/taipanbox/vouchryx:v1.0.2
```

The three required variables are `VOUCHRYX_ISSUER`, `VOUCHRYX_SIGNING_KEY` (unless `VOUCHRYX_SIGNER=keyryx`) and
`VOUCHRYX_TRUSTED_ISSUERS` (see Configuration, below); a missing one aborts the
process, exit code 2, before it binds a socket. `vouchryx-demo` ships in the
same image; reach it with `docker run --entrypoint vouchryx-demo ...` instead.
The image itself binds `127.0.0.1:4310` by default, same as the binary; a
launcher that wants it reachable from outside the container sets
`VOUCHRYX_ADDR=0.0.0.0:4310` itself, as the example above does.

Or build from source (Go 1.27+):

```sh
go build -o vouchryx ./cmd/vouchryx
go build -o vouchryx-demo ./cmd/vouchryx-demo
```

The first tagged release is v0.1.0; later tags are listed on the Releases page.

### Verify the image

Every image is signed keyless with Sigstore and carries a build-provenance
attestation and an SBOM, from the first tag on. With `cosign` and `gh`
installed:

```sh
cosign verify ghcr.io/taipanbox/vouchryx:v1.0.2 \
  --certificate-identity-regexp '^https://github.com/TAIPANBOX/vouchryx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/taipanbox/vouchryx:v1.0.2 -R TAIPANBOX/vouchryx
```

## Configuration

Three values are required: `VOUCHRYX_ISSUER`, `VOUCHRYX_SIGNING_KEY` and
`VOUCHRYX_TRUSTED_ISSUERS`, the last one unless `VOUCHRYX_AGENTS` enrols at
least one agent or `VOUCHRYX_AGENTS_FILE` is set, even to a file of no agents (a
service for agents alone has no human identity provider to trust). A missing or malformed one aborts the start. Every
other value is optional and is listed below with its default. The Cross App
Access grant is closed unless `VOUCHRYX_CLIENTS` is set, and while
`VOUCHRYX_XAA_REQUIRE_DPOP` is `false` (the default) that grant accepts a bearer
token with no DPoP proof.

```
VOUCHRYX_ADDR             where to listen (default 127.0.0.1:4310)
VOUCHRYX_ISSUER           the `iss` this service puts on every token it mints,
                          and the base every DPoP htu is checked against, so
                          behind a TLS terminator it must be the public URL
VOUCHRYX_SIGNING_KEY      path to a PEM EC private key; it issues ES256. Optional
                          with VOUCHRYX_SIGNER=keyryx, where it is the overlap key
VOUCHRYX_SIGNER           `file` (default) or `keyryx`: a working key Keyryx
                          certifies, generated in memory and renewed, instead of
                          the key file (CLAUDE.md invariant 27)
VOUCHRYX_KEYRYX_URL       the Keyryx custody API origin, for example
                          http://keyryx:4340; required with keyryx
VOUCHRYX_KEYRYX_CONSUMER  the consumer name Keyryx's policy grants the key to;
                          required with keyryx
VOUCHRYX_KEYRYX_SOCKET    the unix socket custody gave this consumer, or
VOUCHRYX_KEYRYX_CREDENTIAL_FILE  its key or projected token file: exactly one of
                          the two with keyryx; any KEYRYX variable with file is refused
VOUCHRYX_KEYRYX_ROOT_PIN  the delegation root's kids, one ES384 and one ML-DSA-65,
                          comma separated; required with keyryx. The working key's
                          statement must verify under them before the key signs
                          (CLAUDE.md invariant 28); a malformed pin refuses the start
VOUCHRYX_TRUSTED_ISSUERS  `iss|aud|jwks-path`, one per line; add `|unbound`
                          for an issuer whose subject tokens carry no key
                          (such a token is refused without the marker). The
                          marker never admits an actor token with no key
                          (CLAUDE.md invariant 31). The key set file is read
                          again while this runs
VOUCHRYX_SIGNING_KEYS_PUBLISHED  file mode only: a JWK Set file of public keys
                          served beside the file key and never signing, the next
                          key before a rotation and the previous one after it
                          (CLAUDE.md invariant 32). At most four EC P-256 keys,
                          each with its RFC 7638 thumbprint as kid, no other
                          member than kty, crv, x, y, kid, use, alg; `{"keys":[]}`
                          publishes nothing. Not writable by group or others.
                          Read again while this runs; refused with keyryx
VOUCHRYX_JWKS_RELOAD_SECONDS  how often the key set files of the trusted and
                          the workload issuers and the published signing keys
                          are read again, default 30; 0 reads them at start and
                          on SIGHUP only (CLAUDE.md invariants 29 and 32).
                          SIGHUP reads every one of them at once
VOUCHRYX_AGENTS_RELOAD_SECONDS  how often the agents file is read again, a
                          pending removal retried and the revocation store
                          compacted when due, default 5; 0 does those at start
                          and on SIGHUP only. A whole number of seconds up to a
                          day, anything else refuses the start (CLAUDE.md
                          invariants 33 and 35)
VOUCHRYX_TTL_SECONDS      default 300, capped at 3600
VOUCHRYX_EVENTS_PATH      agent-event NDJSON; unset means nothing is recorded
VOUCHRYX_REVOCATIONS_PATH revocations kept on disk across a restart; unset,
                          a restart forgets them
VOUCHRYX_AUDIT_PATH       the audit journal: every revoke, ban, lift and agent
                          removal, one NDJSON line synced before it is answered,
                          never compacted, never served, mode 600 (660 is taken
                          on a volume mounted with a group, and said); unset, those
                          actions keep only a log line (CLAUDE.md invariant 39)
VOUCHRYX_REVOKE_KEYS      comma-separated keys for /v1/revoke and its lift; unset,
                          both refuse every call. A bare key may do everything;
                          `key|rights|prefix` only the rights named (revoke, ban,
                          lift, joined by +) for subjects under the prefix, which
                          ends in / (`user://acme.example/`), and never by jti
                          (CLAUDE.md invariant 30). A malformed scope aborts the start
VOUCHRYX_CLIENTS         Cross App Access client table, `client_id|agent://td/path|
                          sha256:<64 hex>` per line; unset closes the jwt-bearer
                          grant (unauthorized_client to every call)
VOUCHRYX_RESOURCES       comma-separated absolute URLs the jwt-bearer grant may
                          issue for; required once VOUCHRYX_CLIENTS is set
VOUCHRYX_XAA_REQUIRE_DPOP "true" or "false" (default); requires a DPoP proof on
                          the jwt-bearer grant when true
VOUCHRYX_ALLOWED_AUDIENCES comma-separated absolute URLs a token exchange may
                          issue a token for; unset, only VOUCHRYX_ISSUER
VOUCHRYX_AGENTS           agents issued their own credential, one per line:
                          `agent://td/path|unit|org|sha256:<64 hex>` (the digest
                          of an enrolment key) or
                          `agent://td/path|unit|org|workload:<issuer>#<subject>`;
                          unset closes the client_credentials grant
VOUCHRYX_AGENTS_FILE      the same table in a file, read again while this runs
                          (every VOUCHRYX_AGENTS_RELOAD_SECONDS and on SIGHUP), so
                          enrolling an agent needs no restart (CLAUDE.md
                          invariant 33). Not with VOUCHRYX_AGENTS. A regular file
                          of at most 1 MiB that neither group nor others can
                          write; a file that cannot be used keeps the agents
                          already enrolled and is logged once. A file of no
                          agents (empty, or blank lines only) enrols nobody,
                          and an agent the file no longer names has every
                          token it holds revoked (invariant 35)
VOUCHRYX_WORKLOAD_ISSUERS `iss|aud|jwks-path` per cluster whose projected
                          service-account tokens prove which agent is asking;
                          required for every issuer VOUCHRYX_AGENTS or the
                          agents file binds to. `iss|aud|jwks-path|peer` marks
                          another site's vouchryx (CLAUDE.md invariant 34): its
                          aud is VOUCHRYX_ISSUER exactly, its iss is not, and
                          it has one line
VOUCHRYX_PEER_REVOCATIONS `iss|path` per `|peer` line: the file the carrier
                          (`vouchryx peer-sync`) writes that peer's signed
                          revocation list to, an absolute path; or `iss|unread`,
                          the decision, said at every start, that a revocation
                          at that site does not reach this one. Every peer has
                          one line; a peer with none refuses the start
                          (CLAUDE.md invariant 36)
VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS
                          how often every peer's list file is read again, and
                          at once on SIGHUP: 1 to 30 (default 3). A list older
                          than a minute refuses that peer's agents
```

A missing or malformed value **aborts the process** and names the variable. A
token service that came up trusting nothing would issue nothing and look
healthy; one that came up trusting a default would issue everything.

### Rotating the file key

With `VOUCHRYX_SIGNER=file` the key that signs is `VOUCHRYX_SIGNING_KEY`, read
at start. A rotation publishes the next key before it signs and keeps the
previous key published after, so no verifier refuses a token on either side of
the restart (CLAUDE.md invariant 32):

```sh
./vouchryx-demo keygen -out next      # next.pem private, next.jwks.json public

# 1. publish the next key beside the current one; no restart, the file is re-read
cp next.jwks.json /etc/vouchryx/published.jwks.json
#    VOUCHRYX_SIGNING_KEYS_PUBLISHED=/etc/vouchryx/published.jwks.json

# 2. after the publish-ahead, put BOTH public halves in the file (the next key
#    and the current one), then restart with the next key signing; the file key
#    named in the file too is served once, so every replica, restarted or not,
#    serves both keys throughout
#    published.jwks.json = {"keys":[<next>, <current>]}, then VOUCHRYX_SIGNING_KEY=next.pem

# 3. after the overlap, publish nothing beside it; no restart
echo '{"keys":[]}' > /etc/vouchryx/published.jwks.json
```

With `VOUCHRYX_JWKS_RELOAD_SECONDS=0` the file is read at start only, so steps
1 and 3 need a restart too.

The publish-ahead in step 2 is at least twice the larger of 60 seconds (the
`max-age` the key set states) and the slowest verifier's own refresh interval,
plus `VOUCHRYX_JWKS_RELOAD_SECONDS`. The overlap in step 3 is at least
`VOUCHRYX_TTL_SECONDS` plus the same refresh terms, so the last token the old
key signed has expired before the key leaves the set. The file is a root of
trust for every verifier, so it is refused when its group or others can write
it, and a private member in it refuses the start rather than being dropped.

### What an identity provider has to look like

Measured against a real provider (Keycloak 26.8.1, `labs/oidc-keycloak`), the
trusted-issuer line works as described, with four facts an operator needs:

- **The key set is a file, and a provider rotates its key.** Fetch the
  provider's `jwks_uri` into the file with whatever refreshes things on your
  side (a cron job, a sidecar) and replace the file by writing beside it and
  renaming over it. This service reads it again every
  `VOUCHRYX_JWKS_RELOAD_SECONDS` and holds the keys it has when a read fails;
  to stop trusting a key, remove it from the file. It still fetches nothing
  itself. Mount the directory, not the single file: a container's single-file
  bind mount keeps following the old inode after a rename.
- **`sub` must be a `user://` or `agent://` URI.** A chain entry is one of the
  two (`agent-stack-go`'s grammar), and a provider's own `sub` is an opaque id
  (a UUID in Keycloak, a pairwise id in Entra). The exchange refuses such a
  token with `bad_delegation_chain`, in the log only, until the provider is
  told to write the URI into `sub`: in Keycloak a "Hardcoded claim" or a
  "User Attribute" mapper whose claim name is `sub` replaces the default one
  (`labs/oidc-keycloak/provision.sh` does it for the test realm). A mapping from
  an opaque `sub` to a URI is a naming decision this service does not make.
- **A provider that binds its tokens with DPoP gives a `cnf.jkt` this service
  honours; one that does not needs the `|unbound` marker for its subject
  tokens.** Keycloak 26.8.1 binds access tokens to the client's key when the
  client asks for it, and the thumbprint it writes is the one this service
  computes.
- **The agent's token, the `actor_token`, must carry a `cnf.jkt`, and when the
  subject token carries no key the `DPoP` proof must be signed by the agent's
  key.** An actor token with
  no key is refused (`actor_credential_unbound` in the log), whatever its
  issuer's marker says: there is nobody to check the presenter against, so a
  captured copy would exchange for whoever held any key. An agent that has no
  DPoP-bound token from its provider uses this service's own credential, the
  `client_credentials` grant below, which is always bound.

## Walking the loop

The Surface table above documents seven endpoints, and until 2026-08-27 nothing
outside this repository's own tests could call them: an RFC 8693 exchange takes
two signed input tokens and a DPoP proof whose public key travels in the JWS
header, which is a JOSE client before it is a curl command. The driver that
proved the end-to-end path on 2026-08-26 was written in a scratch directory and
lost with it.

`vouchryx-demo` is that client, shipped.

```sh
go build -o vouchryx-demo ./cmd/vouchryx-demo

# a demo issuer, this service's own signing key, and the caller's key
./vouchryx-demo keygen -out idp -kid idp-1
./vouchryx-demo keygen -out signing
./vouchryx-demo keygen -out holder

# the demo issuer's person tokens carry no key, so it is marked unbound;
# the agent's token it mints is bound to holder.pem
VOUCHRYX_ISSUER=http://127.0.0.1:4310 \
VOUCHRYX_SIGNING_KEY=signing.pem \
VOUCHRYX_TRUSTED_ISSUERS="https://idp.local|http://127.0.0.1:4310|idp.jwks.json|unbound" \
  ./vouchryx &

./vouchryx-demo exchange -url http://127.0.0.1:4310 \
  -idp-key idp.pem -kid idp-1 \
  -iss https://idp.local -aud http://127.0.0.1:4310 \
  -subject user://acme/ada -actor agent://acme/triage \
  -holder-key holder.pem
```

which prints a token carrying, measured on 2026-08-27:

```json
{ "iss": "http://127.0.0.1:4310", "sub": "user://acme/ada",
  "act": { "sub": "agent://acme/triage" },
  "cnf": { "jkt": "97HAPceqERXiSYV7HglWE8AQM2ULJ7Uu_aGryI15Tiw" },
  "iat": 1787862197, "exp": 1787862497, "jti": "McIAWz0jmD82xc8uv7TdYQ" }
```

`cnf.jkt` is the thumbprint of `holder.pem`, the key the agent's token names
and the proof is signed with, which is what makes the token useless to
anybody who lifts it: spending it needs a **fresh** proof from the same key,
per request.

```sh
./vouchryx-demo proof -key holder.pem -htm POST \
  -htu http://127.0.0.1:4100/v1/messages
```

**The second hop.** A token this service issued comes back as the
`subject_token` of a new exchange, so the delegation grows a hop: the HOLDER
presents it, proves its own key, and names the delegate through an
`actor_token` the delegate's IdP bound to the delegate's key (`cnf.jkt`, RFC
9449 section 6). The result keeps the root, appends the delegate to `act`, and
is bound to the delegate's key. For that this service must trust its own
issuer as an input, which is the operator's explicit line and never a default:

```sh
# one issuer per line: the IdP, then this service's own key set
VOUCHRYX_TRUSTED_ISSUERS=$'https://idp.local|http://127.0.0.1:4310|idp.jwks.json|unbound\nhttp://127.0.0.1:4310|http://127.0.0.1:4310|signing.jwks.json'
```

The token being handed on must name this service's own issuer as its `aud`,
which is the self-trust entry's audience, or the entry refuses it. The token
this service issues for the hand-off goes to an audience on
`VOUCHRYX_ALLOWED_AUDIENCES` (see Configuration), or to the issuer when that is
unset. A bound token presented by anyone but its holder issues
nothing, an unbound delegate credential issues nothing (the delegator would be
minting a token in the delegate's name bound to its own key), and a revoked
token issues nothing, whichever party in its chain the revocation names.

**It is a client and it verifies nothing.** Every check stays here, at the
service, which is the only shape in which shipping a minting helper beside a
service that refuses for a living is safe: a wrong credential minted there is
refused here, loudly. Its own tests assert exactly that, by standing up this
server and requiring it to accept, or refuse, what the client produced.

## Cross App Access

`@claude 2026-09-24`, a decision taken under delegated authority and confirmed for 1.0: this service is also a resource authorization server
for Cross App Access, the pattern an enterprise identity provider uses to let
one app hand another app proof of who a person is without ever sharing a
password or a session: RFC 7523's jwt-bearer grant, redeeming an ID-JAG
(`draft-ietf-oauth-identity-assertion-authz-grant-04`) for a short-lived
access token scoped to one configured resource. `POST /v1/token` runs it
beside the existing exchange, on `grant_type`.

Closed by construction: with no `VOUCHRYX_CLIENTS` configured, every call
answers `unauthorized_client`, and `GET /.well-known/oauth-authorization-server`
does not advertise the grant at all.

```sh
# a client's secret, and the digest VOUCHRYX_CLIENTS holds instead of it
printf '%s' 'xaa-demo-secret' | shasum -a 256

VOUCHRYX_ISSUER=http://127.0.0.1:4310 \
VOUCHRYX_SIGNING_KEY=signing.pem \
VOUCHRYX_TRUSTED_ISSUERS="https://idp.local|http://127.0.0.1:4310|idp.jwks.json|unbound" \
VOUCHRYX_CLIENTS="console|agent://acme/console|sha256:ec57e360a7beebe60564bab19e0186a4224a4a44b15461dc139d5130ba6783d7" \
VOUCHRYX_RESOURCES="https://broker.acme.example/mcp" \
  ./vouchryx &

./vouchryx-demo xaa -url http://127.0.0.1:4310 \
  -idp-key idp.pem -kid idp-1 -iss https://idp.local -aud http://127.0.0.1:4310 \
  -sub alice@acme.example -client-id console -client-secret xaa-demo-secret \
  -resource https://broker.acme.example/mcp
```

which prints a token carrying, measured on 2026-09-24:

```json
{ "iss": "http://127.0.0.1:4310",
  "sub": "user://idp.local/x-616c6963654061636d652e6578616d706c65",
  "act": { "sub": "agent://acme/console" },
  "client_id": "console", "idp_iss": "https://idp.local",
  "idp_sub": "alice@acme.example",
  "aud": "https://broker.acme.example/mcp",
  "iat": 1790221720, "exp": 1790222020,
  "jti": "nz0kiLKjhkw7-GE7O6MoRQ" }
```

`sub` is the mapped identity, `user://<lowercase host of the IdP's iss>/<IdP
sub>`; the IdP's own `alice@acme.example` is hex-encoded behind an `x-`
prefix because `@` and `.` in that position are outside the safe character
set this service already uses for a chain entry's path, so the raw value is
never embedded where a `/` or a stray scheme separator could be read as
something it is not. `exp - iat` is exactly 300 seconds, the five-minute cap
set with this grant, regardless of what `VOUCHRYX_TTL_SECONDS` allows the token-exchange
grant to run for.

A wrong client secret is refused with `401 {"error":"invalid_client"}` and a
`WWW-Authenticate: Basic` header; the operator's log names the reason
(`client_auth_failed`), the caller never sees it.

## An agent's own credential

The token exchange turns somebody else's tokens into a delegation; it cannot
give an agent an identity of its own. `grant_type=client_credentials` (RFC 6749
section 4.4) does: an agent enrolled in `VOUCHRYX_AGENTS` asks for a credential
that lives five minutes, is bound to a key it proves it holds (RFC 9449), and
names it, verified offline at every door that holds this service's key set.
Closed while `VOUCHRYX_AGENTS` is unset.

An agent proves who it is to this service, and only to this service, in
exactly one of two ways:

- **an enrolment key**, `client_secret_basic`, where this service holds only
  the key's SHA-256 digest and compares in constant time. The client id is the
  agent's `agent://` URI, so it must be form-urlencoded before the Basic
  encoding, as RFC 6749 section 2.3.1 says (`agent%3A%2F%2Facme...`); the colon
  in an unencoded URI would be read as the separator;
- **a workload token**, inside a cluster: the projected service-account token
  the kubelet already rotates, minted for this service's audience and
  presented as an RFC 7523 client assertion
  (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`).
  It is verified with the cluster's key set from `VOUCHRYX_WORKLOAD_ISSUERS`,
  with the key its `kid` names, the algorithm from the key type, exactly one
  audience, at most an hour of life, and it maps to the one agent bound to its
  `iss` and `sub`. No static secret exists anywhere;
- **a peer site's agent token** (CLAUDE.md invariant 34): another vouchryx,
  marked `|peer` on its `VOUCHRYX_WORKLOAD_ISSUERS` line, issued its own agent
  an agent token addressed to this service, and the agent presents it as the
  same RFC 7523 assertion. On top of a workload token's rules it must be an
  `at+jwt` agent token (`client_id` its `sub`, no `act`), live at most five
  minutes, name a `cnf.jkt` equal to the key of this request's DPoP proof, and
  carry a `jti` of at most 256 printable characters, which is spent once per
  peer, after the key matched and once the token is signed, before it is
  answered (a presenter without the key can neither use a lifted token nor burn
  it, and a refused request, a signing that failed included, leaves the agent
  its token). It maps to an agent bound to that peer, never to one
  enrolled here by key or bound to another issuer. A peer that is also a
  trusted issuer refuses the start.

What comes back is the contract every door verifies:

| where | value |
|---|---|
| header `typ` | `at+jwt` (RFC 9068), exactly, so it is never mistaken for a delegation token or an ID-JAG |
| header `alg`, `kid` | `ES256`, this service's key |
| `iss` | `VOUCHRYX_ISSUER` |
| `sub`, `client_id` | the agent's `agent://` URI, both |
| `aud` | one audience: the `resource` (or `audience`) asked for, from `VOUCHRYX_ALLOWED_AUDIENCES`; this service's issuer when none is asked |
| `iat`, `exp` | at most five minutes apart, whatever `VOUCHRYX_TTL_SECONDS` says |
| `jti` | random, for revocation |
| `cnf.jkt` | the thumbprint of the key that signed the proof |
| `unit`, `org` | from the agent's registry line |
| `auth_src` | `enrolment-key`, or `workload:<issuer>` (a cluster's, or a peer site's vouchryx) |

No refresh token, and `token_type` is `DPoP`. An agent token presented as the
`actor_token` of an exchange, once the operator lists this service's own
issuer as trusted (invariant 13), carries its `unit` and `org` into the
delegation; an identity provider's token never does.

```bash
# the credential field VOUCHRYX_AGENTS holds instead of the key
echo "sha256:$(printf %s "$ENROLMENT_KEY" | sha256sum | cut -d' ' -f1)"
```

**Enrolling an agent needs no restart** when the table is in
`VOUCHRYX_AGENTS_FILE` (CLAUDE.md invariant 33). Write the new table beside the
file, rename it over the file, and send the process a hang-up, or wait for the
next `VOUCHRYX_AGENTS_RELOAD_SECONDS` tick (5 seconds by default):

```bash
cp agents agents.next && echo "agent://acme/scanner|agents|default|sha256:..." >> agents.next
chmod 600 agents.next && mv agents.next agents
docker kill -s HUP vouchryx   # or: kill -HUP <pid>
```

The log says `the enrolled agents changed in <file>, now N agent(s)`, or that
the file was not reloaded and why, in which case the agents already enrolled
stay enrolled. The agents already enrolled are never refused while the list is
replaced. A restart is what this avoids: in keyryx mode a new process asks for
a new working key, and Keyryx starts it `KEYRYX_PUBLISH_AHEAD` later (2 minutes
in stack-single's compose), so no agent got a token for 2 min 10 s when enrolling
took a restart (home lab, 2026-12-05).

**Removing a line removes the agent and ends the tokens it holds** (CLAUDE.md
invariant 35). The reread that drops the agent also puts a subject revocation
for it on `/v1/revocations`, as of that second, so its own token and every
delegation naming it are refused at every door that polls the list; the log
says `removed [agent://...]; every token they held at their removal is revoked` and whether a
restart keeps that (it does with `VOUCHRYX_REVOCATIONS_PATH`). Removing the last
line works the same way: a file of no agents is a valid list that enrols
nobody, and the grant then refuses every agent. Only a file that cannot be read
in full (a half line, a duplicate, a bad mode) is refused, and then nobody is
removed. Enrolling the agent again is an ordinary edit; the revocation does not
become a ban.

**A removal is not lost to a restart or to a full list.** With
`VOUCHRYX_REVOCATIONS_PATH` set, the agents enrolled are kept beside the store
(`<path>.enrolled`, written by rename), so a start revokes every agent that
record names and the configuration no longer enrols, including one taken out of
the file while the service was down. A start that cannot read the record in full
refuses to start rather than guess, and so does one that cannot write it
afterwards (a full disk). The start also sweeps the temporaries a write cut short
by a crash left beside it. A removal found at the start is on the event stream
like any other. When the revocation list is full and refuses
a removal, the removal stays pending: every pass of the watcher tries it again
and says so in the log until the list takes it, and the record keeps it with its
moment, so a restart in between still revokes it. The watcher runs whenever
there is a record, even with no watched file, every
`VOUCHRYX_AGENTS_RELOAD_SECONDS` and on SIGHUP; with that interval at `0`, only on
SIGHUP. While a removal is pending, the exchange and Cross App Access refuse any
request naming that agent (`removal_pending` in the log), because the list does
not refuse it yet and a delegation made then would be dated after the removal;
an agent enrolled again in the meantime is refused only for a token it held at
the removal, as the list's entry will refuse it. A pending moment later
than the start (a clock that stepped back, a record edited by hand) is taken as
the start. A removal the list took and the store
refused is in force in this process and kept in the record the same way, so the
next start revokes it again; once every token it could match has expired the
next pass drops it from the record. A retry is dated at the removal, never at
the retry: an agent enrolled again in the meantime keeps the tokens it was given
after it came back and loses the ones it held before. A removal still pending
when every token it could match has expired (an hour) is given up, and the log
says so.

How long each half takes, for an operator timing a quarantine:

| What stops | When | Measured on stack-k8s, 2026-12-10 |
|---|---|---|
| new tokens for the removed agent | at the next reread: every `VOUCHRYX_AGENTS_RELOAD_SECONDS` (default 5 s) or at once on SIGHUP, plus the time the file takes to arrive (a ConfigMap's kubelet sync) | about 43 s from the ConfigMap edit, with the reread then at 30 s |
| tokens it already holds, at a door | that reread, plus the door's next poll of `/v1/revocations` (tokenfuse: `TOKENFUSE_DELEGATION_REVOCATIONS_INTERVAL_MS`, default 3 s) | 9.5 to 10.8 s from a revocation to the gateway's first refusal |
| an agent removed while the service was down | at the start, from the enrolled record beside the store; then the door's next poll | |
| a line whose credential, `unit` or `org` changed under the same agent id | never: that is the same agent, re-keyed or re-billed, not a removal; its tokens keep the old values for their life; revoke what it holds through `POST /v1/revoke` | |
| this site's token, used as a peer assertion at another site | at that site, after its carrier's next fetch of this site's signed list and its next read (default 3 s each), when it reads this site's list; a site that marks this one `unread` takes it only once and only while it lives (five minutes); ban the agent there too | |

To stop an agent at once, send the hang-up after the file lands, or revoke or
ban it through `POST /v1/revoke`, which does not wait for a reread.

**An agent at another site gets this site's token without the doors here
trusting that site.** The doors keep one issuer each. The other site's vouchryx
is a peer line here, its agent is bound to it in the registry, and the agent
exchanges its own site's token for this one's (the cloud is `$CLOUD`, the
forge `$FORGE`):

```text
# on the cloud: the forge is a peer, its key set is the one the forge serves
VOUCHRYX_WORKLOAD_ISSUERS="$FORGE|$CLOUD|/etc/vouchryx/forge.jwks.json|peer"
# the forge's agent, bound under the forge's name for it
echo "agent://forge.example/agents/edge|edge|forge|workload:$FORGE#agent://forge.example/agents/edge" >> agents

# the agent: a forge token addressed to the cloud, then the cloud's own
grant_type=client_credentials resource=$CLOUD                        -> $FORGE/v1/token
grant_type=client_credentials client_assertion=<forge token>         -> $CLOUD/v1/token
  client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
  (each request with a DPoP proof from the same agent key)
```

The cloud token says `auth_src: workload:$FORGE`, and its `delegation_issued`
record names the forge token's `assertion_iss` and `assertion_jti`, so a trail
joins the two issues. A ban here stops the agent by this site's id or by the
forge's name for it.

**A revocation at the forge reaches the cloud** (CLAUDE.md invariants 36 and
37). The forge serves its list signed, a carrier beside the cloud's vouchryx
writes it to a file, and the cloud verifies it with the forge's key set it
already holds, so neither the carrier nor anything between the sites can forge
or edit it. The cloud itself fetches nothing:

```text
# beside the cloud's vouchryx, the same image with other arguments
vouchryx peer-sync --from $FORGE/v1/revocations.jws --to /var/lib/vouchryx/forge.jws
# on the cloud
VOUCHRYX_PEER_REVOCATIONS="$FORGE|/var/lib/vouchryx/forge.jws"
```

A forge token the forge revoked (by `jti`, or by its agent issued until then)
is refused here (`peer_assertion_revoked`, in the log). While no list from the
forge has verified, or the one held is older than a minute, every forge agent
is refused here (`peer_revocations_never_read`, `peer_revocations_stale`), and
this site's own agents are not affected; the token is not spent by such a
refusal. A subject revocation at the forge is also put on this site's own list
against the agent the forge's name is bound to here, dated when this site first
read it, so what this site already issued that agent stops at every door that
polls this site's list too (`revoked_by: peer:$FORGE` on the event). A site
that decides not to read a peer's list says so: `VOUCHRYX_PEER_REVOCATIONS="$FORGE|unread"`.

The carrier runs as its own process or container beside the cloud's vouchryx,
the only one of the two with a route to the forge, and the two share the
directory the file is in: the carrier writes it mode 0644 by rename, so
vouchryx, running as another user, needs only to traverse the directory and
read the file. One directory may hold several peers' files, one file per peer
(two peers naming one file refuse the start); a carrier stopped mid-write leaves
a `.<file>.peer-sync-*` temporary, which the next carrier for that file removes
at its start. The peer's list is asked about the forge's own name for its
agent, never this site's id for it.

**Stopping an agent is one call**, and so is letting it back:

```bash
# REVOKE_KEY is one key taken from VOUCHRYX_REVOKE_KEYS (the comma-separated
# list); for a scoped `key|rights|prefix` entry it is the key part alone
curl -s -X POST http://127.0.0.1:4310/v1/revoke \
  -H "Authorization: Bearer $REVOKE_KEY" \
  -d '{"subject":"agent://acme/triage","ban":true,"actor":"user://acme/op","reason":"stopped"}'

curl -s -X POST http://127.0.0.1:4310/v1/revoke/lift \
  -H "Authorization: Bearer $REVOKE_KEY" \
  -d '{"subject":"agent://acme/triage","actor":"user://acme/op","reason":"fixed"}'
```

A ban is a subject revocation (every token naming the agent, anywhere in its
chain, issued until now, dies at every door that polls the list) and a
standing refusal of every grant to issue anything naming it again: its own
credential, a delegation to or from it, an ID-JAG redemption. It is kept in
`VOUCHRYX_REVOCATIONS_PATH` beyond its revocation's own expiry and survives a
restart; the answer says `"durable": false` when no store is configured. A
lift is written to the store before it takes effect, so a lift the disk
refused leaves the ban standing.

## Where the crypto lives

**Not here.** Verification, the algorithm allowlist, the DPoP proof check and
the `act` chain are `agent-stack-go/delegation`, pinned in `go.mod` (`agent-stack-go/v2`
v2.1.0, which carries the `keyclient` the wave-2 signing work uses). The JWS of a token this service issues is assembled by
`internal/signer` (CLAUDE.md invariant 27), which signs with the file key, or,
with `VOUCHRYX_SIGNER=keyryx`, with the working key held by `keyclient` and
certified by Keyryx. Keyryx's statement for that key is verified against the
delegation root this service pins, in `internal/statement`, before the key is
used (invariant 28). In keyryx mode this service is a client of Keyryx
custody's routes and serves none of them: `POST /v1/keys/{name}/challenge` and
`POST /v1/keys/{name}/delegate` certify the working key (through `keyclient`),
`GET /v1/jwks/{name}` reads Keyryx's published set for `vouchryx` and the
delegation root `keyryx.delegation-root`, and `GET /v1/statements/{kid}` is the
custody route a served key's statement could be checked against, which this
service does not call (see Limits). `internal/keyryxtest` is the fake
custody the tests run against and serves the first three.
`delegation.SignES256` is no longer called. This
service imports the library. When that was measured, on 2026-09-16 over every Go
repository in the stack, it was the only Go service that did. Measured again on
2026-11-04 over `main` of `wardryx`, `keyryx`, `idryx`, `scopyx`, `heraldyx`,
`mockryx`, `qryx`, `costcrew` and `typryx` (`git grep` for the package's import
path): `wardryx` (`internal/agenttoken`, since 2.3.0) and `keyryx` (its request
authentication, key store and statements) import it, and the others import
nothing from it. What this service issues is verified at TokenFuse's two doors
(its Rust `delegation` crate, offline, from a configured issuer and JWKS) when an
operator turns that on, and, for an agent's own token and its DPoP proof, by
wardryx's `/v1/decide` when `WARDRYX_AGENT_TOKEN_ISSUER` is set (wardryx 2.3.0).
Wardryx reads a `chain_proven` fact a door established for a delegation chain;
it does not verify a chain itself.

Measured 2026-09-27 end to end, on a lab image built from this repository's
`main` and run in a three-node cluster: with the gateway's delegation door on
(polling `GET /v1/revocations` once a second) and a wardryx policy denying an
unproven chain, a claimed delegation with no token was refused, and a chain
proved by a token exchanged through `vouchryx-demo exchange` plus a fresh
`vouchryx-demo proof` per call answered three real model calls. Revoking the
subject took effect between the two: a call 0.9 seconds after the revocation
still answered, and one 2.2 seconds after, and every one afterward, was
refused. Verifying this needs the gateway configured with the JWKS this
service itself serves at `GET /.well-known/jwks.json`, never the JWKS a
`vouchryx-demo keygen` file writes for a demo IdP key: the two are different
keys, and pointing the gateway at the wrong one refuses every token.

That is not tidiness. Two implementations of "is this signature valid" that
disagree is a hole nobody sees until somebody walks through it, and the issuer
having its own copy is the worst arrangement available: the one process that
mints tokens would be the one process nobody else's tests cover.

It lived here for exactly one day, which was the day it took to find out that a
proof's key lookup could never match and that the chain lost its root. Both
tests moved with the code.

## The four things that make this hard to get wrong

**The algorithm comes from the key, never from the token header**, and **a
token is verified with the key it names and no other**. Both now live in
`agent-stack-go/delegation` with their tests; the second exists because a
planted mutant survived here first, and the test that closed it passed for the
wrong reason before that.

**The chain grows at the right end.** RFC 8693 nests `act` current-first;
agent-passport orders `on_behalf_of` root-first. Getting it backwards produces a
token that verifies perfectly and asserts that the root delegated to nobody.
And the two are not one list reversed: the RFC keeps the subject OUT of `act`,
the estate puts the root INTO the chain, so the mapping is `[sub] + reverse(act)`.
*Found by the end-to-end test, which caught a chain with the human missing from
it.*

**A refusal is not an oracle.** Every rejection is the same OAuth error with no
detail about which check failed. Told which of eight failed, an attacker walks
them one at a time. The detail goes to the event stream.

## Events

`delegation_issued` (info), `delegation_denied` (high), `delegation_revoked`
(high), in the shared `taipanbox.dev/agent-event` envelope. Severity is fixed
per type here exactly as it is in tokenfuse's own crate, so no call site can
pick one. An agent's own credential is `delegation_issued` with
`grant: "client_credentials"`, filed under the agent; a ban is
`delegation_revoked` with `ban: true`. A lift writes no event, because none of
the three types means "a ban ended"; its record is the store line, the log
line and, with `VOUCHRYX_AUDIT_PATH` set, the audit journal's line.

An event is filed only under an agent (SPEC 6.1), so a revocation by `jti` and
a ban or revocation of a person write no event either. The record of every
operator action is the audit journal (`VOUCHRYX_AUDIT_PATH`, CLAUDE.md
invariant 39), a file of this service's own, one line per action:

```json
{"schema":"vouchryx/audit/v1","ts":"2026-12-18T10:00:00.123456789Z","action":"ban","outcome":"applied","subject":"user://acme/bob","actor":"user://acme/alice","reason":"left the company","key":"key:3f9a0c11d2e4","issued_before":1797588000,"expires":1797591600,"durable":true}
```

`action` is `revoke`, `ban`, `lift`, `agent_removed` or `peer_revoked` (a peer
site's revocation mirrored onto the agent bound to it here, CLAUDE.md invariant
37); `outcome` is `applied` or `refused`, with `refusal` naming why. `key` is
the revoke key's fingerprint, never the key, and is empty for a removal, whose
`actor` names the configuration, and for a mirror, whose `actor` names the
peer (`vouchryx:peer:<iss>`). A request that held no valid key is not recorded. The line is
written in the same step as the change to the list and the store, after both,
and synced before the answer. A revocation the journal cannot take stays in
force and answers 503 (`audit_not_durable` in the log) saying it is in force; a
lift is refused while the journal is broken, because it gives an authority back.
A refused line keeps at most 512 bytes of each free-text field and says how long
it was. A journal removed or rotated away while the service runs breaks at the
next action, as a failed write does.

## Testing

644 tests. Tier T3: these are authorization decisions where a wrong answer is
silent.

The badge counts runs, subtests included: 878 of them. The two numbers answer different questions (how many `Test` functions, how many runs) and `scripts/readme-numbers.sh` holds both to the suite.

**The peer issuer (invariant 34) was planted with 36 faults, one at a time: all
36 were caught by a named test, two of them only after the suite was
strengthened.** Each peer rule dropped in turn (the `typ`, `client_id`, `act`,
the five-minute cap, `cnf.jkt`, the jti, its length bound and its character
check), the `typ` compared case-insensitively, the cap raised to six minutes,
the jti bound moved by one, the rules asked of ordinary lines instead, the
bound key or the jti's lifetime not handed back, the marker never set or
accepted on a trusted issuer, the self-issuer, audience (dropped and compared
by prefix), one-line and also-trusted checks dropped, the marker not passed to
the verification, the proof key not compared, the jti not spent, spent before
the key is compared, spent before the audience is judged, spent per agent,
spent at a second reading of the clock, the peer half not kept, the ban asked
about this site's id only, the missing cache not refused, the peer's token not
named on the record, `ForWorkload` falling back to an agent enrolled here or
ignoring the issuer, and `main` not wiring the cache (caught by the two-binary
test). The two survivors: the jti spent per agent rather than per peer (a jti
is unique per issuer, and `TestAReplayedPeerAssertionIsRefused` now presents a
spent jti on a token for another agent of the same peer), and both
`ForWorkload` faults, which `TestAPeerTokenNamesOnlyAnAgentBoundToThatPeer`
missed once the jti rule refused its cases first; its cases now carry a usable
jti.

**Peer revocations (invariants 36 and 37) are held by 65 named mutants, each
killed by the test named beside it in `scripts/peer-revocation-mutants.sh`**,
which CI runs on every pull request the same way: the door never asking the
peer's list, asking it after the jti is spent or about this site's id alone, a
peer with no list, a never-read list or a stale miss let in, `unread` ignored;
the held list aged from its delivery, emptied by a bad file, a failure said on
every read or a recovery never said, a subject handed on at every read, a token
entry handed on, a hit on the second name missed, a FIFO opened, an oversized
file read; the mirror dated at the peer's moment, naming the peer's id, retried
as of the retry, dropped when refused, kept from the store or recorded as the
agents file's; two lists signed for one second, the first dated in the start's
second, an unreadable entry signed, an oversized list served, a trailing
newline; the configuration accepting a peer with no line, a line for no peer,
a relative path, an interval of zero or past thirty; the carrier following a
redirect, writing an error page or a body past the cap, fetching faster than a
second or saying a failure on every fetch; a hang-up not reading the lists,
and `main` wiring none (caught by the two-binary test,
`TestTwoRealSitesShareOneRevocation`, which runs the forge, the carrier and the
cloud as three processes); and a peer filling this site's list: a mirror
added beside the last instead of in its place, a raise replacing an earlier
moment or another actor's revocation, what is remembered of a peer growing with
every list, a subject named at many moments handed on at the last one listed;
and the review's second pass: a mirror dated before the list was installed or
written outside the store's lock, a pending mirror not asked at the doors or
asked about later tokens, the peer's list asked about this site's id, the file
opened blocking, a token's entry or an expired one mirrored, a pending mirror
never given up, the actor, reason or keys of a mirror wrong, two peers on one
file or the interval with every peer unread accepted, the carrier sweeping
nothing or every carrier's temporaries, a list too large signed again on every
request, and a mirror missing from the audit journal, recorded as an operator's
revocation, or its refused line not reported. The library-side checks of a signed list (its `typ`, its `iss`,
the key it names) are agent-stack-go's and are mutated there, not here.

**The jti replay cache's per-issuer bound (invariants 34 and 18) is held by 22
named mutants, each killed by the test named beside it in
`scripts/replay-bound-mutants.sh`**, which CI runs on every pull request in
the same way: the bound dropped, judged before the repeat, applied to the whole
cache, a count never raised or never given back or never forgotten, the total
ceiling dropped or answered with the issuer's error, an entry still counting in
the second it expires, the earliest expiry not tracked, the default bounds
swapped or equal, the prune keeping the latest expiry, the lock removed (run
under `-race`), the quiet peer refused through the door, the Cross App Access
jti rule dropped, off by one or letting a space through, and the log reasons
(peer bound, peer whole cache, Cross App Access bound, unusable jti).

**The clock rule of the exchange (invariant 14) is held by 27 named mutants,
each killed by the test named beside it in `scripts/clock-mutants.sh`**, which
CI runs on every pull request the same way: the clamp and the 60-second offset
dropped, halved, or applied to this service's own tokens, the bound dropped,
made inclusive and made zero, `iat` or `nbf` not read and an unreadable date
accepted, the NumericDate reader taking any number, the exchange reading the
clock a second time, the pending removals asked with another `iat`, each
refusal logged under another reason, and the same for Cross App Access and the
agent grant's workload assertion. The tests move the clock between the
revocation and the exchange (0, 1, 29, 59 and 61 seconds), because a clock
frozen across both let a rule that held for one second pass them.

**A scoped revoke key's share of the list and the jti spends (invariants 30,
18 and 34) are held by 19 named mutants, each killed by the test named beside
it in `scripts/scope-quota-mutants.sh`**, which CI runs on every pull request
the same way: the share not asked, off by one, or counting every subject,
asked before a repeat is recognised, an empty prefix taken as no scope, the
reserve for the other keys dropped or held against them too, the scoped bans
let into the reserve, held to the live share or not capped under one prefix, a prefix at its bans logged as the hourly share, the revoke route or
`recordRevocation` passing no scope, a full share answered as success, the
ID-JAG's jti spent before the resource is selected, before the ban list is
asked, before the token is signed, or never, and a peer's jti spent before the
token is signed.

**The revocation store (invariants 17 and 38) is held by 33 named mutants,
each killed by the test named beside it in `scripts/store-mutants.sh`**, which
CI runs on every pull request the same way: the snapshot dropping a standing
ban or keeping a lifted one, the compaction's snapshot and each (list, store)
pair taken outside the one lock that orders them, the append handle left on the
replaced file, a failed compaction clearing the store's refusal and a
successful one keeping it, a failed reopen appending to the replaced file, the
lock skipped or taken on the data file the rename replaces, each half of when a
compaction is due, the count not kept or not reset, the start's sweep of a
crashed compaction's temporaries removing nothing or too much, the pass
compacting regardless or never, the removals it made durable kept as
undurable, the watcher never compacting, a lift lifting nothing, a standing
ban written by the clock rather than by what memory holds, the byte bar
measured from zero or never moved, a closed broken store left compactable, a
directory that cannot be synced while running ignored, the lock not kept or a
removed lock file not noticed or not said, and the signer built before the
store is this process's own. The lock
against a second built binary and its release by SIGKILL are held by
`internal/manifest`.

**The audit journal (invariant 39) is held by 59 named mutants, each killed by
the test named beside it in `scripts/audit-mutants.sh`**, which CI runs on
every pull request the same way: a revocation, a lift, a refusal (each route)
or a removal not recorded, a store-refused revocation recorded as durable and a
lift on a working store recorded as not, a lift made while the journal is
broken, a revocation or a lift whose record failed answered 200, a removal's or
a retry's refused record not reported or not logged, a record naming no key or
stamped at the wall clock, a failed write or sync not breaking the journal and
a broken or closed one taking the next write, a journal others can reach or a
path that is not a regular file opened, a new journal created readable by
others, the lock skipped, a torn last line kept or cut one byte short or
searched for in the first window only, the journal never handed to the server,
an unset journal not said, one that cannot be opened letting the service
start, and a journal path on another file this service owns, beside the store,
with spaces or naming a directory accepted; a removal the store refused recorded
as durable, a journal no longer at its path taking the next write, a file
swapped in after the open taken, another owned file under another name (a
linked directory, a relative path, a hard link) opened or compared only as
spelled, a journal its group can reach refused or not said, one another user
owns or in a directory others can write opened, a sticky directory refused, the
tail judged by a size read before the lock, the same revocation repeated held
again or held as another's, a plain revocation covering a ban, a ban replacing
a revocation recording no ban, a 503 for a revocation or a lift in force not
saying so, a lift asking whether the subject is banned outside its step, a
refused line kept whole, a line stamped to the second, and the health route
silent about a broken journal. A record that survives a SIGKILL and the next
start, a journal renamed away under the running binary, and one that is the
store through a linked directory are held by `internal/manifest`.

**The removal of an agent (invariant 35) is held by 54 named mutants, each
killed by the test named beside it in `scripts/quarantine-mutants.sh`**, which
CI runs on every pull request: it runs the named tests on the unchanged tree
first, then plants each mutant alone, requires its test to fail on an assertion
(a build failure or a panic does not count) and restores the file. The list
covers the table of no agents, the reread's revocation and its moment, the
store write, the event, the retry of a removal the full list refused and the
refusal at the exchange and at Cross App Access while it is pending, the
enrolled record and the start that reconciles it, the events writer opened
before that start, the watcher running with no watched file, the record written
again after a failed write and after a store-refused removal ages out, a future
pending moment, trailing data, the sweep of a crashed write's temporaries, the
configuration named in the audit, and the list's own clock.

**The agents file (invariant 33) was planted with 19 faults, one at a time: 18
were caught by a named test.** The registry's swap made a no-op and its nil
guard dropped, the file's mode, size and regular-file-before-open checks
dropped, the workload-issuer check dropped at start and skipped on the reload,
a failure reported on every pass, a recovery never reported, an unchanged file
reported as changed, the bytes taken never remembered, both variables accepted
together, the file not remembered at start, the hang-up ignored by the watch
loop, SIGHUP not subscribed (the built binary then ends on a hang-up), the
watch pass skipping the agents, the interval not wired, and the agents file not
counted as a watched file (an agents-only service then watched nothing). The
survivor is the regular-file check made after the open: the check before the
open refuses a directory or a FIFO first, the same survivor as invariant 32's.

**The published signing keys (invariant 32) were planted with 24 faults, one at
a time: 23 were caught by a named test.** Every check of the file's reading
dropped in turn (the member allowlist, the private-member refusal, the
thumbprint, kty and crv, the coordinate length, the canonical encoding, use,
alg, a duplicate kid, a member beside `keys`), the bound raised to five, an
empty set refused, the mode check, the size bound and the keyryx-mode refusal
dropped, the reload skipping the file or emptying the set on a failed read,
the published keys not served, the file key served twice, `max-age` 600, the
lifetime stated in keyryx mode too, and either lock of the key source dropped
(caught under `-race`). The survivor is the regular-file check made after the
open: the same check made before the open refuses a directory or a FIFO first,
so dropping the second one alone changes nothing a test can see.

**The actor credential's key (invariant 31) was planted with 8 faults, one at a
time: all 8 were caught by a named test.** The unbound-actor check dropped, the
check narrowed back to the hand-off, the result bound to the proof key, the
first-hop key match dropped, the key match applied to hand-offs too, the
refusal filed under nobody, the refusal's reason renamed, and the demo's actor
token minted without its key. The check narrowed back to the hand-off is caught
by `TestACapturedUnboundAgentCredentialIsNotExchangedOnAFirstHop` alone: the
first-hop key match still refuses that exchange, under the wrong reason, which
the test reads in the log.

**The revoke key scope (invariant 30) was planted with 10 faults, one at a time:
all 10 were caught by a named test.** A scoped key always refused, the jti check
dropped, the rights check dropped, the prefix check dropped, either route not
asking, a ban judged as a plain revocation, the lift asking after the ban list,
an unknown right accepted and a prefix without its closing `/` accepted. The jti
check dropped is caught by `TestRevokeKeyRefusal` alone: through a route the
prefix check still refuses an empty subject, so the route test stays green.

**The statement check (invariant 28) was planted with 21 faults, one at a time:
19 were caught by a named test.** The two that survive each remove one of two
comparisons of the key a statement certifies, its kid and its point, and each is
redundant alone: the claims already make the kid the thumbprint of the point, so
a mismatch in one is a mismatch in the other. Removed together they are caught
(`TestAStatementCertifyingAnotherKeyIsRefusedAtUse`).

**The key set reload (invariant 29) was planted with 12 faults, one at a time:
all 12 were caught by a named test.** A reload that merges instead of replacing,
an unusable file that empties the held set, the lookups returning the copy taken
at start, the workload issuers skipped, the file not validated as the start
validates it, the interval compared after the multiplication, a failure reported
on every pass, an unchanged file reported as changed, a recovery never reported,
a loop that reads nothing and an interval that is read and ignored; the last two
only the real-binary test (`TestAProviderThatRotatesItsKeyIsFollowedByARealProcess`)
sees.

**Ten mutants were planted in the security paths while that code lived here;
nine were caught immediately and one survived.** Closing it is
`TestATokenIsVerifiedWithTheKeyItNamesAndNoOther`, which moved to
`agent-stack-go` with the code it guards. Cross App Access (`internal/xaa`)
planted its own set, named in `CLAUDE.md` invariants 18 to 20; the one
survivor there is caught only by the happy-path test, not by the one named
for the credential it breaks, and both are named so the reason is not lost.

Coverage, re-measured 2026-10-13 with `go test ./internal/<pkg>/... -cover`
after Cross App Access landed: `xaa` 95.1% (new: pure functions with no HTTP
or process boundary to leave untested), `config` 95.9% (was 95.2%), `revoke`
86.8% (86.4% on 2026-09-24), `demo` 75.0% (was 70.8%), `api` 84.2% (was 87.5%, the one
that moved down: `internal/xaa`'s own share of the request path is now
counted in `xaa`, not here, and a few of `tokenJWTBearer`'s internal
`server_error` paths, a bad random source, a signing failure, are the same
kind of practically unreachable branch the exchange handler already leaves
uncovered). The JOSE, DPoP and chain coverage moved with the code to
`agent-stack-go`.

Re-measured 2026-10-18 with the same command after an agent's own credential
and the ban landed: `agents` 95.5% (new), `api` 85.3% (83.9% before the
change), `config` 94.4% (93.8%), `revoke` 87.8% (86.8%), `xaa` 95.0% and
`demo` 72.4%, both unchanged. What stays uncovered in the new code is the same
kind of branch: a bad random source and a signing failure in
`tokenClientCredentials`.

Re-measured 2026-11-27 in CI, the number `.coverage-floor` holds
(`go test -race -coverprofile ./...`, the `total:` line of `go tool cover
-func`): 91.5% of statements, up from 72.6%. Most of the gap was three
packages with no tests, which count as 0%: `cmd/vouchryx` and
`cmd/vouchryx-demo` now start through a `run` function the tests drive with an
operator's environment and arguments (82.7% and 93.0%), and
`internal/keyryxtest` (92.4%) is held to keyryx's own refusals, because every
keyryx-mode test here runs against it. **36 faults were planted in the
code these tests cover, one at a time, and every one was caught by a named
test**; one of them, an input token's array `aud` matched by prefix, survived
the whole earlier suite. What stays uncovered is mostly a bad random source, a
signing or marshalling failure, a disk that fails mid-write, and the loop in
`main` that only a ticking clock reaches (the real-binary test in
`internal/manifest` runs it).

```bash
go test ./... -race
go vet ./...
staticcheck ./...
./scripts/features-are-bound.sh
./scripts/readme-numbers.sh
./scripts/every-refusal-reaches-the-operator.sh
./scripts/every-issuance-checks-the-ban.sh
./scripts/every-subject-exchange-asks-the-marker.sh
./scripts/agents-have-one-reading.sh
./scripts/quarantine-mutants.sh
./scripts/store-mutants.sh
./scripts/audit-mutants.sh
./scripts/scope-quota-mutants.sh
./scripts/every-list-change-is-audited.sh
./scripts/gates-have-teeth.sh    # needs a clean tree
```

## Limits

How this version works, and where each claim was run.

- **A subject token from an issuer marked `|unbound` is still a bearer token.**
  Any agent holding its own bound credential can exchange a captured copy; the
  marker is the operator accepting that for that issuer (CLAUDE.md invariant
  26). And a captured actor token with no key, though it issues nothing, still
  lets its presenter file `delegation_denied` events under that agent.

- **A peer's revocation arrives with a delay, and a peer marked `unread`
  sends none.** A revocation at the peer is in the next second's signed list,
  then waits for the carrier's next fetch (`--every`, default 3 s) and this
  site's next read (`VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS`, default 3 s);
  until then a token the peer revoked is still exchanged here. A ban here stops
  the exchange at once. For a peer marked `unread` the revocation never arrives:
  revoke at both sites, or ban here (CLAUDE.md invariant 36).
- **A carrier that stops stops the peer's agents here within a minute.** The
  list held ages from the moment the peer signed it, and at a minute old every
  agent of that peer is refused until a fresh list arrives (fail closed). A
  peer that is down, or serving `503` while no key is certified, has the same
  effect. This site's own agents are not affected.
- **A peer's subject revocation is mirrored here once per process.** Which
  peer revocations were already mirrored is held in memory, so after a restart
  the next list read mirrors each one again, dated at the restart: what this
  site issued the agent before the restart is revoked a second time and what it
  issues afterwards is not. A peer revocation by `jti` is not mirrored: nothing
  here records which of this site's tokens was issued from which peer token.
  However often a peer revokes the same agent again, this site's list holds
  one mirror of it, the latest, so a peer cannot fill the list this site's
  operators revoke on. While this site's list is full a mirror waits, and the
  agent's tokens held at that moment are refused at the exchange door and at
  Cross App Access (`mirror_pending`) until the list takes it.
- **The two sites' clocks must agree within about half a minute.** A list
  whose `as_of` is more than 30 seconds ahead of this site's clock is refused,
  and one more than a minute behind is stale, so a peer whose clock runs 30
  seconds ahead or about 50 seconds behind this one (a minute less the seconds
  the carrier and the reread take) has every agent refused here, with
  `peer_revocations_stale` or "too far ahead" in the log. A peer up to 30
  seconds ahead also makes its held list count as fresh for up to 90 seconds of
  this site's time, so a carrier that withholds the list delays a revocation by
  up to 90 seconds, not 60.
- **After a restart this site takes an older list within the minute.** The
  moment of the list held is in memory, so right after a restart a carrier
  that hands over an older signed list (still under a minute old) has it
  installed, and a token only the newer list names is exchanged until the newer
  one arrives: the same bound as a carrier withholding the list.
- **Two starts inside one second can sign two lists for one moment.** Each
  process dates its first list the second after it started, and the last moment
  signed is not kept beside the store, so a crash loop that starts twice in one
  second, or a clock stepped back across a restart, can sign a moment the earlier
  process already signed with other content; a peer then holds whichever list
  its carrier handed it last for that second.
- **This upgrade needs one line per peer.** A `|peer` line of
  `VOUCHRYX_WORKLOAD_ISSUERS` with no `VOUCHRYX_PEER_REVOCATIONS` line refuses
  the start, naming both variables. `iss|unread` keeps the earlier behaviour
  and says so at every start.
- **A scoped revoke key holds at most 1,000 live entries of the revocation
  list under its prefix** (`revoke.MaxEntriesPerScope`), and all scoped keys
  together never take the last 1,000 of its 10,000 entries, or of its standing
  bans (`revoke.ReservedForUnscoped`). So a feed given a narrow key, or a leak
  of that key, cannot fill the list the doors poll: past its share it is
  answered 503 (`revocation_scope_full` in the log) while a key that can revoke
  anybody, and this service's own removals and peer mirrors, still revoke.
  Standing bans are not in the hourly share, since a ban never lapses: a feed
  that bans leavers is held to 1,000 an hour. They are capped apart at 4,500
  under one prefix (`revoke.MaxBansPerScope`, half of what the scoped keys
  hold together), so one leaked scoped key cannot take every ban the others
  could make; that cap does not lapse, and its refusal is
  `revocation_scope_bans_full` in the log: lift bans, or use a bare key. The share is the
  PREFIX's, counted from the list: two keys with one prefix share it, a
  narrower scoped key under a broader prefix fills the broader one's share
  too, and a bare key's revocations under the prefix count against it. A feed
  that must revoke more than 1,000 people within an hour needs the constant
  raised in code, or a bare key.
- **The peer jti cache is in memory**, like the Cross App Access one: a restart
  forgets it, so a peer token presented before a restart can be presented once
  more after it, inside its five minutes, and only by the holder of the key it
  is bound to.
- **The peer jti cache holds at most 10,000 entries per peer and 50,000 in
  all.** A peer agent that mints its own tokens without limit and exchanges
  about thirty a second fills its own share in five minutes, and from then on
  only that peer's exchanges are refused (`peer_replay_issuer_full`, in the
  log) until its entries expire; every other peer is served. The whole cache
  at 50,000 (five peers each at their bound) refuses every peer
  (`peer_replay_cache_full`), so the memory stays bounded however many peers
  are configured. The share is per peer, not per agent: one agent of a peer can
  fill its peer's share and refuse that peer's other agents. Both fail closed. The numbers are constants in
  `internal/xaa/replay.go`, not settings, like every other bound here
  (`revoke.MaxEntries`); a peer that legitimately exchanges more than thirty
  tokens a second sustained needs them raised in code.
- **A peer's key set is a file**, read again every `VOUCHRYX_JWKS_RELOAD_SECONDS`
  (invariant 29). When the peer rotates its key (a keyryx-mode peer every 36
  hours), the file has to follow or the peer's agents stop at their next
  exchange; the agents of this site carry on. Each site's `VOUCHRYX_ISSUER` has
  to be its own: a peer line naming this service's own issuer refuses the start.

- **One instance per revocation store, by construction** (invariant 38). The
  store is a local file and the process that opens it holds an exclusive lock
  on `VOUCHRYX_REVOCATIONS_PATH.lock` for its life; a second process started on
  the same path refuses to start with exit code 2 and names the path. There is
  no replication and no sharing between instances: two would each answer for
  revocations the other cannot see, and the replay caches and the keyryx
  working key are per process too. High availability is a restart, not a
  replica (both launchers run one instance; stack-k8s uses `Recreate` on a
  `ReadWriteOnce` claim). The lock is `flock`, so the kernel releases it when
  the process dies, SIGKILL included. On a network filesystem it is only as
  good as that filesystem's `flock`: NFS mounted with `nolock` or
  `local_lock=flock` keeps the lock on one node, so two nodes can each hold it.
  The lock is taken on the path as given, so two paths that reach one file
  through a symlink or a bind mount each get their own lock: give every
  instance the same path. A volume this process cannot write fails closed:
  the lock file cannot be created and the start is refused. The lock file
  stays beside the store: never remove it while the service runs; if it is
  removed or replaced, the watcher's pass logs a WARNING that one process per
  store is no longer enforced. The store is compacted while the service runs,
  on the watcher's agents pass (every `VOUCHRYX_AGENTS_RELOAD_SECONDS`, and only on
  SIGHUP when that is `0`), once the lines appended since the last rewrite
  reach the larger of 1,000 and twice the live entries, or the file reaches
  the larger of 4 MiB and twice the size the last rewrite left, and at once
  after a write the disk refused: a store that refused one write answers
  `503 revocation_not_durable` to every later one until that compaction, which
  writes everything memory holds and takes writes again (invariant 17). While
  running, a compaction whose directory cannot be synced after its rename
  leaves the store refusing writes until the next one succeeds; at the start
  that sync is best effort, because the file it replaces holds every entry
  the new one does. fsync ordering is held by reading the code.
- **The DPoP replay cache is in memory too**, bounded by a 60-second window. For
  one window after a restart, a captured proof could be replayed once.
- **Two enforcement points verify these tokens on a request path.** TokenFuse's
  gateway has been the first caller since 2026-08-26:
  `crates/gateway/src/revocations.rs` polls `GET /v1/revocations` in a
  background task, installs the snapshot under a lock, and both doors read it
  synchronously through `chainproof::resolve`, the LLM proxy in `proxy.rs` and
  the MCP broker in `mcpbroker.rs`, where a revoked delegation answers 401. It
  is off until `TOKENFUSE_DELEGATION_REVOCATIONS` names a URL; naming one makes
  the first fetch a startup condition, the fail mode defaults to closed, and
  naming it with no issuer configured is refused with the same exit code as any
  other check that could never fire. The second is wardryx, since 2.3.0: with
  `WARDRYX_AGENT_TOKEN_ISSUER` set, `internal/agenttoken` verifies an agent's own
  token and its DPoP proof with `delegation.VerifyRelayedAccess`, builds a
  `delegation.Revocations` from `WARDRYX_AGENT_TOKEN_REVOCATION_URL` and asks it
  on every call (and since 2.5.0 the record of accepted proofs is shared through
  the database). What no Go service does is set `delegation.Options.Revoked`
  for a delegation chain: wardryx's check is the agent token's.
- **The audience list is trusted as written.** Whoever sets
  `VOUCHRYX_ALLOWED_AUDIENCES` decides which resources a delegation may be
  spent at. Nothing here checks that a listed URL is the resource the operator
  meant, and an audience left off the list is refused, not reconciled.
- **In file mode the publish-ahead and the overlap are the operator's to keep.**
  `VOUCHRYX_SIGNING_KEYS_PUBLISHED` publishes the next and the previous key
  beside the file key (see "Rotating the file key"), but the process keeps no
  state that says how long a key has been published, so a restart onto a key
  published a second earlier is not refused. A key in that file is published
  whether or not anybody holds its private half: the kid being its thumbprint
  names the key, it does not prove possession. In keyryx mode Keyryx publishes
  the working key's current and next keys, and this service serves that set as
  it gets it; the overlap is Keyryx's to keep, and the tests here run against a
  fake custody (`internal/keyryxtest`).
- **A restart in keyryx mode pauses issuance for the publish-ahead time.** The
  working key lives in this process's memory only, so a new process asks Keyryx
  for a new one while the previous one is still valid, and Keyryx starts it
  `KEYRYX_PUBLISH_AHEAD` later; until then every token request answers 503
  `no_certified_signing_key` and `/healthz` says so. The key is not kept on
  disk across a restart, by the owner's decision of 2026-12-05: a private key
  written anywhere serialisable is on CLAUDE.md's "never without a
  conversation" list. Enrolling an agent no longer restarts the process
  (invariant 33), which removes the restart this was measured on; a restart for
  an upgrade still pauses. How long, read from the code of this service,
  agent-stack-go's keyclient and keyryx, with stack-single's settings
  (publish-ahead 2 minutes, overlap 10 minutes):
  - **certified at the first ask: publish-ahead plus one poll, at most 2 min
    10 s.** Measured in the home lab on 2026-12-05: 2 min 10 s.
  - **refused once: at most 7 min 10 s.** keyclient waits 5 minutes after any
    failed certification before it asks again (a constant in agent-stack-go,
    not a setting here), then the publish-ahead and one poll follow. The second
    restart in the home lab on 2026-12-05 paused for 6 min 47 s, which fits this
    within the probe's step and does not fit the first case.
  - **at keyryx's bound: at most 17 min 10 s.** Keyryx keeps at most four live
    keys per name, and every restart leaves the old process's key live for its
    72 hours plus the overlap, with nobody holding it. At the bound a new key
    is refused (`409 too_many_live_keys`) until the second-oldest live key of
    this service has signed for the overlap. After two restarts a few seconds
    apart that is up to 12 minutes, the asks fall at 0, 5, 10 and 15 minutes,
    and the publish-ahead and one poll follow.
  Which case happened is in the log: every refused ask is a
  `vouchryx: signer:` line naming the route and the status.
- **The working key is renewed at half its life.** For the 72-hour statement
  that is every 36 hours. The wave-2 decision names a daily renewal; keyclient
  renews at half the statement's life, and a 48-hour statement would give a
  daily cadence. Not changed here.
- **The root's keys come over the channel and are bound by kid, not trusted as
  read.** `internal/statement` verifies both halves of Keyryx's statement under
  the root keys named in `VOUCHRYX_KEYRYX_ROOT_PIN`. Those keys are read once from
  custody at `/v1/jwks/keyryx.delegation-root`; a key is accepted only if its kid
  is the thumbprint of that key and the kid is pinned. The pin is the trust root,
  and the channel carries only bytes that the pin then checks. Rotating the root
  is a new pin and a restart. Until the owner rules on where the root comes from,
  this is this repository's reading (CLAUDE.md invariant 28).
- **The served key set is not filtered by statement.** Verifiers read the set
  this service serves: Keyryx's published set, and in the overlap the file key's
  public half. Only the working key's own statement is checked. A party on the
  channel that puts its own public key into that set is not caught here. Checking
  each served kid against Keyryx custody's `GET /v1/statements/{kid}` (a route of
  custody, not of this service) is the larger half of the wave-2 verification
  design and is not built.
- **The statement format is a copy of keyryx's, tested against this repository's
  fake custody.** `internal/statement` follows keyryx's `internal/statement` at
  origin/main 43bb8c4. The tests sign with `internal/keyryxtest`, which follows the
  same format.
- **A statement that verifies is not a statement that is current.** A revoked
  working key is not learned from the statement; it is learned from Keyryx's
  published set, which is what the served-set item above leaves unchecked.
- **A failed certification is retried on keyclient's fixed five-minute wait.** A
  Keyryx that comes back is used within that wait; the service issues nothing
  until then.
- **A fresh key is used only after this service's cache holds it.** The cache is
  refreshed every ten seconds, so a new certification waits up to that long
  before the first token, and health answers `503` meanwhile.
- **`/healthz` is a readiness signal in keyryx mode.** It answers `503` while no
  working key is certified. A liveness probe on that path would restart the
  process while Keyryx is down, and the restart would not help.
- **Where a `subject_token` comes from is out of scope.** This accepts one from
  a configured issuer. The live run exchanged a real provider's token once the
  provider wrote a `user://` or `agent://` URI into `sub` (see "What an identity
  provider has to look like" above); how an opaque `sub` becomes such a URI is
  not decided here.
- **The real provider run against is Keycloak 26.8.1**: RS256 and ES256 realm
  keys, DPoP-bound and bearer access tokens, a rotated key and a service
  account's token as a workload assertion (`labs/oidc-keycloak`,
  `docs/live-oidc-run.md`).
- **It binds HTTP, not TLS,** and warns when the bind is routable; terminating
  TLS is the deployment's job. The DPoP `htu` it checks is built from
  `VOUCHRYX_ISSUER`, not from the request's own socket, so a terminator
  rewriting the scheme and host in front of it does not by itself break the
  check; this is measured through `httptest` requests carrying a literal URL.
- **The hand-off was run with a real provider's DPoP-bound subject token**
  (Keycloak, `labs/oidc-keycloak`) as the first hop and with this service's own
  delegation tokens as the later ones. There is no lineage in a token, so
  revoking a parent by `jti` does not cascade to tokens already exchanged from
  it (revoke the party by `subject` for that).
- **The name `vouchryx` is final** (`@decided 2026-12-18`): the image name (`ghcr.io/taipanbox/vouchryx:v1.0.2` today), the event `source` and the issuer convention keep it.
- **One process owns a revocation store** (`@decided 2026-12-18`): a second one refuses to start, and high availability is left to 2.0 (invariant 38).
- **`scripts/the-algorithm-comes-from-the-key.sh` no longer measures anything
  here**, because the file it reads moved. It is removed rather than left
  reporting OK on nothing: a gate whose subject is gone must say so, and the
  simplest way to say it is not to have it. The rule it held is an invariant of
  `agent-stack-go` now, with its own gate there.
- **Cross App Access is exercised against tokens this repository's own tests
  and demo client mint,** through `internal/xaa` and `vouchryx-demo xaa`. The
  live run against Keycloak covered the token-exchange and client_credentials
  grants.
- **The jti replay cache is in memory, bounded, and a restart forgets it.** It
  has the same shape the DPoP replay window already has: for one assertion's
  lifetime after a restart, a captured ID-JAG could be redeemed once more
  than it should be. It holds the same two bounds as the peer cache, 10,000
  entries per identity provider and 50,000 in all (`assertion_replay_issuer_full`
  and `assertion_replay_cache_full` in the log), where it used to be 10,000
  shared. An assertion's jti must be 1 to 256 printable ASCII characters
  (`assertion_bad_jti`), so the full cache is about 15 MB of keys. The share is
  per identity provider, not per client.
- **A service account's token from Keycloak has been presented as a workload
  token,** as an RFC 7523 assertion (`labs/oidc-keycloak`). The workload path is
  otherwise exercised against RS256 tokens the tests mint in the shape a
  kubelet writes.
- **The agent token's door is proven by TokenFuse's tests and one live run.**
  TokenFuse's gateway admits an agent token of
  this service's shape at its LLM doors and its tool-call check, and relays it
  through its MCP broker. It needs a DPoP proof that names the token and is
  used once, and it refuses a revoked agent. The tests are
  `crates/gateway/tests/it/agent_token_is_the_door_credential.rs` in TokenFuse,
  present since its v1.16.0 release (2026-10-18); the door is off unless the
  operator sets `TOKENFUSE_AGENT_TOKENS` to `accept` or `require`. A live run on
  2026-10-26, on one host against TokenFuse 1.20.1, admitted ten agent tokens
  and refused a replayed proof. The estate's own records hold that measurement.
  TokenFuse's tests mint their tokens with its own helper.
- **The `at+jwt` header is signed by a local copy of agent-stack-go's
  signer**, because that library writes `typ: JWT` and takes no header. Every
  token it mints is verified in the tests by the library's own verifier, so the
  two cannot drift without a test going red; the copy goes when the library
  grows a `typ` parameter.
- **A ban without `VOUCHRYX_REVOCATIONS_PATH` is forgotten by a restart**, like
  every revocation there; the answer says so (`"durable": false`).
- **Without `VOUCHRYX_AUDIT_PATH` an operator's action keeps only a log line.**
  A revocation by `jti`, a ban or revocation of a person and every lift write
  no event (an event is filed only under an agent), and the store forgets what
  has expired; the startup log says so. With it, the journal grows by one line
  per action and is never compacted or rotated by this service: rotating it is
  the operator's, by moving it aside while the service is stopped (it holds a
  lock on the file and refuses to start on a journal another process holds). A
  journal moved, removed or replaced while the service runs is noticed at the
  next action and breaks the journal as a failed write does, so a rotation
  without a stop costs lifts until a restart.
  Once a write to it fails the journal takes no more lines until a restart: from
  then on revocations still work and answer 503, and lifts are refused. A
  refused request's line is best effort, and the line of the first write that
  fails is lost even when that write is a lift, which is then in force; the log
  says so. A process killed after the store synced an action and before the
  journal synced its line leaves the action in force with no line: no caller
  was answered, and the restart does not add the line. A refused request's line
  keeps 512 bytes of each free-text field, so a key can still grow the journal
  by about two kilobytes per refused request; the journal shares its volume
  with the store, and a full volume breaks both. The journal holds who revoked
  whom and why, so others may not read it and it is never served; its group may
  (a Kubernetes `fsGroup` volume adds the group's bits), and the startup log
  says so. The store and the event stream hold some of the same, as before.
- **A removal from the agents file is remembered only with a store.** Without
  `VOUCHRYX_REVOCATIONS_PATH` there is no enrolled record, so an agent taken out
  of the file while the service was down gets no revocation at the start, and a
  restart forgets a removal's revocation; the startup log says both. Ban such an
  agent (`POST /v1/revoke` with `"ban": true`). A line whose credential changed
  under the same agent id is the same agent re-keyed, not a removal, so what it
  holds is revoked only when an operator revokes it. The first start of this
  version has no record yet, so an agent removed in the same change as the
  upgrade is not revoked by it: revoke it explicitly.
- **A clock stepped backwards can leave a token outside a revocation.** Every
  revocation covers tokens issued at or before its second; a host clock that
  steps back between an issue and a removal (or a `POST /v1/revoke`) dates the
  entry before the token. Stepped back across a restart, it also makes the new
  process sign revocation lists dated at moments the old one already signed,
  which a peer refuses as older than the one it holds until the clock catches up. Keep the clock disciplined (NTP slews rather than
  steps).
- **A token from another issuer is judged as if minted up to 60 seconds before
  its `iat`.** An identity provider's clock may run up to 60 seconds ahead of
  this one, so a subject revocation covers a token from another issuer (an
  identity provider's subject or actor token, a Cross App Access assertion)
  whose `iat`, clamped to this clock, less 60 seconds is at or before the
  revocation. A token minted before the revocation is refused however far
  ahead its issuer's clock ran within that minute. The decided price: a token
  from that issuer re-issued within 60 seconds after a subject revocation is
  refused too, and the re-issue works from the 61st second. This service's own
  tokens (an agent's own credential, a hand-off) work from the next second.
- **An identity provider whose clock runs more than 60 seconds ahead is
  refused, from this version on.** Every subject or actor token whose `iat` or
  `nbf` is more than 60 seconds ahead of this clock, or is present and not a
  NumericDate (a string, `null`, a negative or an absurdly large number), is
  answered `invalid_grant` until that clock catches up; the log says
  `subject_not_yet_valid` or `actor_not_yet_valid`. Earlier versions checked
  only `exp` here. Cross App Access logs `assertion_iat_in_future`,
  `assertion_not_yet_valid` or `assertion_bad_numeric_date`; the agent grant
  logs `client_assertion_refused` with the reason in its detail. An `nbf` of
  `0` or equal to `iat` (Keycloak, Entra ID, a kubelet) is unaffected.
- **Only agents are reconciled across a restart.** A Cross App Access client
  removed from `VOUCHRYX_CLIENTS`, or a trusted or workload issuer removed from
  its variable, keeps what it was already issued until that expires (five
  minutes, or `VOUCHRYX_TTL_SECONDS`); revoke its agent or ban it to stop it.
- **A removal here reaches a peer site only through its signed list.** The
  removal is a subject revocation on this site's list, so a site that reads
  this site's signed list (invariant 36) refuses the removed agent's token
  there after the carrier's next fetch and its next read, and revokes what it
  issued the agent from it. A site that marks this one `unread` keeps taking
  the token within its five-minute life, and a delegation its exchange makes
  from it lives up to that site's `VOUCHRYX_TTL_SECONDS` (at most an hour); ban
  the agent there too.
- **A writer that truncates the agents file in place can be read mid-write.**
  An empty or shorter list read that way is taken, so for one reread the agents
  it misses are refused and their tokens revoked; that fails closed, and the next
  reread enrols them again. Replace the file by rename, as a ConfigMap does.
- **An enrolment key is readable by the agent process that holds it**, as any
  bootstrap credential is; what it buys is one credential per agent, usable
  only here, stopped at runtime by a ban. A workload token avoids the static
  secret but is just as readable inside its pod.
- **`client_secret_basic` is the only client authentication method.**
  `private_key_jwt`, which the MCP extension also names, is not implemented;
  a client that only supports it cannot use this grant.

## Status

- [x] RFC 8693 exchange with nested `act`, ES256, short-lived by default
- [x] Sender-constrained with RFC 9449 DPoP, `cnf.jkt` bound to the caller key
- [x] Revocation by `jti` or by `subject`, with a required actor and reason
- [x] `vouchryx-demo` ships the client, so the loop is walkable from a shell
- [x] `stack-up --with-delegation` brings it up in front of the gateway
- [x] Cross App Access (RFC 7523 jwt-bearer, an ID-JAG in), closed while
      `VOUCHRYX_CLIENTS` is unset; `vouchryx-demo xaa` walks it from a shell
- [x] An agent's own five-minute credential (`client_credentials`, DPoP
      required), by enrolment key or by a cluster's workload token; closed
      while `VOUCHRYX_AGENTS` is unset
- [x] One-call stop: a ban that holds until lifted and survives a restart
- [x] Agents of another site: a peer vouchryx's bound, one-time agent token in,
      this site's own token out, only for agents bound to that peer
- [x] A peer's revocations read here from its signed list, carried by
      `vouchryx peer-sync`, and mirrored onto the agent bound to it
- [x] Run against a real OpenID provider, Keycloak 26.8.1: `labs/oidc-keycloak`, `docs/live-oidc-run.md`
- [ ] An upper IdP in the sandbox; the profile mints a demo issuer instead
- [x] Rooms in the other repos' shared stack diagram, which now includes Vouchryx

## Licence

Apache-2.0, like the rest of the stack. See [LICENSE](./LICENSE).
