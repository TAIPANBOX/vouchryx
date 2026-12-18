# Compatibility

`TAIPANBOX/vouchryx` promises the surface below from its 1.0. A frozen name, claim, route, code or format is not removed, renamed or given a different meaning within a major version; an additive thing may appear in a minor; anything not listed here is not promised.

Status: this is the 1.x contract, written ahead of the v1.0.0 tag (draft, 2026-12-18).

`@decided 2026-12-18`: the designs CLAUDE.md recorded as open to reversal (invariants 18, 22, 23 and 25 to 35, and the ones added with the 1.0 work) are confirmed as the 1.0 contract. A change to any of them after 1.0 needs a major version. The same holds for the name `vouchryx`: the image `ghcr.io/taipanbox/vouchryx`, the event `source` and the issuer convention are final.

`@decided 2026-12-18`: one process owns a revocation store. Single instance is a stated and enforced property of 1.x (invariant 38); high availability is left to 2.0.

## Frozen

### The agent token (invariant 24)

- Header: `typ: at+jwt`, `alg: ES256`, the service's `kid`.
- Claims: `iss`, `sub` and `client_id` (both the agent), one `aud` as a string, `iat`, `exp` (at most five minutes after `iat`, whatever `VOUCHRYX_TTL_SECONDS` says), `jti`, `cnf.jkt`, `unit`, `org`, `auth_src` (`enrolment-key` or `workload:<iss>`).
- Never present: `act`, a refresh token. Response `token_type` is `DPoP`.
- The five minute cap may be lowered, never raised, within 1.x.

### The delegation token (invariants 3, 13, 14, 31)

- `act` nests the chain current-first (RFC 8693); `exchange.Chain` is the join with the estate's root-first `on_behalf_of`.
- `cnf.jkt` binds the token to the key the actor's credential names; the key is never the presenter's choice.
- `scope` follows the subject's own claim when none is asked (invariant 15). `unit` and `org` are copied only from an actor token this service minted (invariant 24).
- The lifetime never exceeds the configured cap (`VOUCHRYX_TTL_SECONDS`, at most `config.MaxTTL`).

### The two revocation wire forms

- `GET /v1/revocations` (invariant 21): `{"as_of": <unix>, "revocations": [...]}`, each entry `jti`, `subject`, `issued_before`, `expires` (the dedicated type `revoke.PublicEntry`). Never `actor` or `reason`. An empty list is `[]`, never `null`. A member may be added in a minor only after the question "does a verifier need this?" is answered; a member is never renamed or removed.
- `GET /v1/revocations.jws` (arrives with the peer revocations work, shipped in 1.0): a compact ES256 JWS, header `typ: vouchryx-revocations+jwt` and the signer's `kid`, payload the body above plus `iss`. It answers 503 through the refusal path while no key is certified.

### Routes

| Route | Method | Notes |
|---|---|---|
| `/v1/token` | POST | grants: `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693, DPoP), `client_credentials` (invariant 23), `urn:ietf:params:oauth:grant-type:jwt-bearer` (Cross App Access, invariant 18) |
| `/v1/revoke` | POST | revoke by `jti` or `subject`, `"ban": true` with a subject (invariants 6, 25, 30) |
| `/v1/revoke/lift` | POST | ends a ban (invariant 25) |
| `/v1/revocations` | GET | unauthenticated public list |
| `/v1/revocations.jws` | GET | signed list |
| `/.well-known/jwks.json` | GET | the published key set; the launchers' readiness probe |
| `/.well-known/oauth-authorization-server` | GET | advertises `client_credentials` only when agents are enrolled |
| `/healthz` | GET | in keyryx mode 503 until a working key is certified |

### Refusal codes (invariant 5 and its exceptions)

A refusal never says which check failed. On the token route: `invalid_grant` for every credential check; `invalid_scope` for a widened scope; `invalid_target` for an audience off `VOUCHRYX_ALLOWED_AUDIENCES` or a resource off `VOUCHRYX_RESOURCES`; `invalid_client` (with `WWW-Authenticate: Basic`) and `unauthorized_client` for client authentication and a closed grant; `invalid_request`, `unsupported_grant_type`, `server_error`. On the revoke routes: `revocation_not_authorised` and the scoped-key reasons (403), `revocation_not_durable` (503), the body errors (400). The reason strings in the operator's log are not part of the contract (see below).

### Environment variables

Every name in `components.json` (under `checked.env`) keeps its meaning and its required or optional status within 1.x:

`VOUCHRYX_ADDR`, `VOUCHRYX_ISSUER`, `VOUCHRYX_SIGNING_KEY`, `VOUCHRYX_TRUSTED_ISSUERS`, `VOUCHRYX_TTL_SECONDS`, `VOUCHRYX_EVENTS_PATH`, `VOUCHRYX_REVOKE_KEYS`, `VOUCHRYX_REVOCATIONS_PATH`, `VOUCHRYX_CLIENTS`, `VOUCHRYX_RESOURCES`, `VOUCHRYX_XAA_REQUIRE_DPOP`, `VOUCHRYX_ALLOWED_AUDIENCES`, `VOUCHRYX_AGENTS`, `VOUCHRYX_AGENTS_FILE`, `VOUCHRYX_WORKLOAD_ISSUERS`, `VOUCHRYX_JWKS_RELOAD_SECONDS`, `VOUCHRYX_SIGNING_KEYS_PUBLISHED`, `VOUCHRYX_SIGNER`, `VOUCHRYX_KEYRYX_URL`, `VOUCHRYX_KEYRYX_CONSUMER`, `VOUCHRYX_KEYRYX_SOCKET`, `VOUCHRYX_KEYRYX_CREDENTIAL_FILE`, `VOUCHRYX_KEYRYX_ROOT_PIN`.

The variables the 1.0 pull requests add (`VOUCHRYX_PEER_REVOCATIONS`, `VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS`, `VOUCHRYX_AUDIT_PATH`, `VOUCHRYX_AGENTS_RELOAD_SECONDS`) join this list when those pull requests merge. Also frozen: the line grammars of `VOUCHRYX_TRUSTED_ISSUERS` (with `|unbound`), `VOUCHRYX_WORKLOAD_ISSUERS` (with `|peer`), `VOUCHRYX_AGENTS`, `VOUCHRYX_CLIENTS` and `VOUCHRYX_REVOKE_KEYS` (`key|rights|prefix`), and the rule that a malformed value refuses the start with exit code 2 (invariants 8, 16).

### On-disk formats

- **The revocation store** (`VOUCHRYX_REVOCATIONS_PATH`, invariants 17, 38): one JSON object per line, members `jti`, `subject`, `issued_before`, `expires`, `actor`, `reason`, `ban`, `lift`. The lock file beside it is `<path>.lock`. A 1.x binary reads every store a 1.x binary wrote.
- **The enrolled record** (`<path>.enrolled`, invariant 35): one JSON value, members `enrolled` (list of agent ids) and `pending` (agent id to Unix second).
- **The audit journal** (`VOUCHRYX_AUDIT_PATH`, shipped in 1.0): append-only NDJSON of every revoke, ban, lift, removal and mirrored peer revocation, never compacted and never served. Members may be added in a minor; none is renamed or removed.

### Events

The `source` is `vouchryx` on every event. Types: `delegation_issued`, `delegation_denied`, `delegation_revoked` (agent-passport SPEC 6.2). Severity is fixed per type (`high` for denied and revoked, `info` for issued, invariant 10). A new type under this source, or a new `data` member, is additive; a consumer ignores what it does not know (SPEC 6.1).

## Additive within a major

- new routes, new optional request parameters, new optional environment variables whose default keeps today's behaviour;
- new members in a JSON response, a store line, the enrolled record, the audit journal or an event's `data`;
- new refusal reasons in the operator's log and new `reason` values on events;
- new `|`-separated marker fields on a configuration line, where an absent field keeps today's meaning;
- long-poll on `GET /v1/revocations` (`wait` and `after`), an older door that ignores it keeps polling.

## Not promised

- the wording of any log line, and the order of lines at start-up;
- the exact `reason` strings in logs (the OAuth code a caller sees is promised, the diagnosis is not);
- metrics names, if any are added;
- the layout of `internal/`, Go package APIs, and the `vouchryx-demo` tool;
- timing beyond what the README states as a default (poll and reread intervals are defaults an operator may set);
- the container image's base layers and the digests inside it.

## Versions

Semantic versioning. A patch fixes a defect and changes nothing above. A minor adds only what "Additive within a major" lists. Removing or renaming anything under "Frozen", changing what a frozen claim, route or code means, or changing one of the confirmed 1.0 designs, needs a major version. A change that only tightens a refusal (an input that was wrongly accepted is now refused) is a security fix and may land in a minor with a release note that says so.

## Support

The newest minor gets every fix; the previous minor gets security-relevant fixes for 90 days after the newer one is tagged.
